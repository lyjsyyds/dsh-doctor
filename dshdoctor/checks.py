"""体检：安装 / Profile / 插件解析 / 市场状态 / 运行环境 / 日志。"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from . import paths, util
from . import runtime as rt
from .findings import FixSpec, Report, Risk, Severity

# 插件解析顺序：profile 的 node_modules 优先，其次是安装目录里内置的包
INSTALL_PREFIX = "dsh/node_modules"
SPECIAL_NM = {".bin", ".pnpm", ".modules.yaml", ".package-lock.json", ".vite", ".cache", ".tmp", "node_modules"}


@dataclass
class Context:
    layout: paths.Layout
    deep: bool = False
    offline: bool = False
    progress: Callable[[str], None] | None = None
    report: Report = field(default_factory=Report)

    pkg: dict[str, Any] | None = None
    pkg_error: str = ""
    bundles: list[str] = field(default_factory=list)
    deps: dict[str, str] = field(default_factory=dict)
    lock_text: str = ""
    patch_text: str = ""
    market_state: dict[str, Any] | None = None
    market_error: str = ""
    pending: dict[str, Any] | None = None
    pending_error: str = ""
    packages: dict[str, Any] = field(default_factory=dict)   # 已安装插件的 package.json
    lock_names: set[str] = field(default_factory=set)        # 锁文件 importers 里声明过的包名
    process_pids: set[int] = field(default_factory=set)
    process_ports: list[tuple[int, str]] = field(default_factory=list)
    web_port: int | None = None

    def say(self, message: str) -> None:
        if self.progress:
            self.progress(message)

    # ---------------------------------------------------------------- 便利属性

    @property
    def profile(self) -> paths.ProfileInfo:
        return self.layout.profile

    @property
    def node_modules(self) -> Path:
        return self.layout.profile.node_modules

    def pkg_dir(self, name: str) -> Path:
        return self.node_modules / name

    def resolve(self, name: str) -> tuple[str, Path | None] | tuple[None, None]:
        candidate = self.pkg_dir(name)
        if candidate.is_dir():
            return "profile", candidate
        if self.layout.asar and self.layout.asar.exists(f"{INSTALL_PREFIX}/{name}"):
            return "install", None
        return None, None

    def has_lock_entry(self, name: str) -> bool:
        if name in self.lock_names:
            return True
        text = self.lock_text
        if not text:
            return False
        # packages: 段里的条目形如 `  name@1.2.3:`
        return f"{name}@" in text

    def add(self, *args, **kwargs):
        return self.report.add(*args, **kwargs)

    def needs_pnpm(self) -> tuple[str, ...]:
        return ("pnpm",) if not self.layout.pnpm_cmd() else ()


# --------------------------------------------------------------------- 小工具


def _read_package_json(path: Path) -> tuple[dict[str, Any] | None, str]:
    if not path.is_file():
        return None, "文件不存在"
    try:
        data = util.read_json(path)
    except util.JsonError as exc:
        return None, str(exc)
    if not isinstance(data, dict):
        return None, "顶层不是 JSON 对象"
    return data, ""


def _entry_problem(pkg_dir: Path, data: dict[str, Any]) -> str | None:
    for key in ("main", "module", "dsh"):
        value = data.get(key)
        if isinstance(value, str) and value:
            direct = pkg_dir / value
            if direct.is_file():
                return None
            for suffix in (".js", ".mjs", ".cjs", ".json"):
                if (pkg_dir / (value + suffix)).is_file():
                    return None
            return f'{key} 指向的入口不存在: {value}'
    if data.get("exports"):
        return None
    if (pkg_dir / "index.js").is_file():
        return None
    return "缺少入口（package.json 无 main/exports，且无 index.js）"


def _exact_version(spec: str) -> str | None:
    spec = (spec or "").strip()
    if re.fullmatch(r"v?\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.\-]+)?", spec):
        return spec.lstrip("v")
    return None


def _installed_names(node_modules: Path) -> list[str]:
    names: list[str] = []
    if not node_modules.is_dir():
        return names
    try:
        for child in node_modules.iterdir():
            name = child.name
            if name.startswith(".") or name in SPECIAL_NM:
                continue
            if not child.is_dir():
                continue
            if name.startswith("@"):
                try:
                    for sub in child.iterdir():
                        if sub.is_dir():
                            names.append(f"{name}/{sub.name}")
                except OSError:
                    continue
            else:
                names.append(name)
    except OSError:
        return names
    return sorted(names)


# ------------------------------------------------------------------ 上下文构建


def _parse_lock_names(text: str) -> set[str]:
    """从 pnpm-lock.yaml 的 importers 段里取出已声明的包名。

    形如：
        importers:
          .:
            dependencies:
              dsh-blue-moon-translator:
                specifier: link:C:/...
    这里只认「缩进 4-8 格 + 冒号结尾」的名字行，跳过 dependencies/specifiers 等段名。
    """
    if not text:
        return set()
    skip = {"dependencies", "devDependencies", "optionalDependencies", "specifiers", "peerDependencies"}
    names: set[str] = set()
    inside = False
    for line in text.splitlines():
        if not inside:
            inside = line.startswith("importers:")
            continue
        if line and not line.startswith((" ", "\t")):
            break  # 回到顶层键，importers 结束
        match = re.match(r"^\s{4,8}(\S[^:]*?):\s*$", line)
        if not match:
            continue
        key = match.group(1).strip().strip("'\"")
        if key and key not in skip:
            names.add(key)
    return names


def build_context(layout: paths.Layout, deep: bool = False, offline: bool = False,
                  progress: Callable[[str], None] | None = None) -> Context:
    ctx = Context(layout=layout, deep=deep, offline=offline, progress=progress)
    ctx.report.profile_name = layout.profile.name

    ctx.say("读取 profile 配置")
    data, error = _read_package_json(layout.profile.package_json)
    ctx.pkg, ctx.pkg_error = data, error
    if data:
        dsh_section = data.get("dsh")
        if isinstance(dsh_section, dict):
            profile_section = dsh_section.get("profile")
            if isinstance(profile_section, dict):
                raw = profile_section.get("bundles")
                if isinstance(raw, list):
                    ctx.bundles = [str(x) for x in raw if isinstance(x, (str, int, float))]
        deps = data.get("dependencies")
        if isinstance(deps, dict):
            ctx.deps = {str(k): str(v) for k, v in deps.items()}

    try:
        ctx.lock_text = util.read_text(layout.profile.lock_file)
    except OSError:
        ctx.lock_text = ""
    ctx.lock_names = _parse_lock_names(ctx.lock_text)
    try:
        ctx.patch_text = util.read_text(layout.profile.patch_file)
    except OSError:
        ctx.patch_text = ""

    ctx.say("读取插件市场状态")
    state_path = layout.profile.market_dir / "state.json"
    if state_path.is_file():
        try:
            loaded = util.read_json(state_path)
            ctx.market_state = loaded if isinstance(loaded, dict) else None
            if ctx.market_state is None:
                ctx.market_error = "顶层不是 JSON 对象"
        except util.JsonError as exc:
            ctx.market_error = str(exc)
    pending_path = layout.profile.market_dir / "pending-updates.json"
    if pending_path.is_file():
        try:
            loaded = util.read_json(pending_path)
            ctx.pending = loaded if isinstance(loaded, dict) else None
            if ctx.pending is None:
                ctx.pending_error = "顶层不是 JSON 对象"
        except util.JsonError as exc:
            ctx.pending_error = str(exc)

    ctx.say("枚举已安装插件")
    for name in _installed_names(layout.profile.node_modules):
        pkg_dir = layout.profile.node_modules / name
        data, error = _read_package_json(pkg_dir / "package.json")
        ctx.packages[name] = {"dir": pkg_dir, "data": data, "error": error}
    return ctx


# ---------------------------------------------------------------------- 安装


def check_install(ctx: Context) -> None:
    install = ctx.layout.install
    if not install.found:
        ctx.add(
            "I001", Severity.CRITICAL, "没有找到 DSH 安装",
            "既没有从环境变量 DSH_INSTALL_DIR 找到安装目录，也没有在注册表卸载项和常见安装位置里"
            "找到含 resources/app.asar 的目录。",
            category="install",
            manual="确认 DeepSeek Harness 是否还装在机器上；重装后本工具会自动识别。"
                   "若装在非常规位置，用 --install \"<安装根>\" 或设置 DSH_INSTALL_DIR 指过去。",
        )
        return

    if not install.asar or not install.asar.is_file():
        ctx.add(
            "I003", Severity.CRITICAL, "安装包体缺失：resources/app.asar 不存在",
            f"安装根 {install.body} 下没有 resources/app.asar，程序无法启动。",
            category="install",
            evidence=f"body={install.body}",
            manual="需要重新安装 DSH；缺失的是整个应用包体，脚本无法重建。",
        )
        return

    ctx.add(
        "I900", Severity.INFO, "安装已识别",
        f"版本 {install.version or '?'}（desktop {install.desktop_version or '?'}），"
        f"来源 {install.source}，asar {util.human_size(install.asar.stat().st_size)}。",
        category="install",
        evidence=f"{install.asar}",
    )

    if ctx.layout.asar is None:
        ctx.add(
            "I004", Severity.CRITICAL, "app.asar 头部损坏，无法读取内置包清单",
            "ASAR 头部（前 16 字节 + JSON 头）解析失败。程序启动会直接报错，插件树也无法构建。",
            category="install",
            evidence=ctx.layout.asar_error or "未知原因",
            manual="这是包体损坏，脚本无法原地修复：重新安装即可恢复。"
                   "若只想保留插件配置，重装前备份 profile 目录（本工具「生成交接包」会带上）。",
        )
        return

    archive = ctx.layout.asar
    if not archive.exists(f"{INSTALL_PREFIX}/@deepseek-ai/dsh"):
        ctx.add(
            "I005", Severity.CRITICAL, "安装包内缺少核心运行时 @deepseek-ai/dsh",
            "app.asar 里应有 dsh/node_modules/@deepseek-ai/dsh，缺失说明包体被裁剪或写坏。",
            category="install",
            manual="重新安装 DSH。",
        )
    if not archive.exists(install.cli_js()):
        ctx.add(
            "I010", Severity.PROBLEM, "安装包内缺少 CLI 入口",
            f"未找到 {install.cli_js()}，命令行入口 dsh.cmd 会失败。",
            category="install",
            manual="重新安装 DSH。",
        )

    if not install.node_exe:
        ctx.add(
            "I006", Severity.PROBLEM, "内置 Node 运行时缺失",
            "未找到 resources/runtime/*/dependencies/node/bin/node.exe，插件的安装与更新都要用它。",
            category="install",
            evidence=f"runtime={install.runtime_dir}",
            manual="重新安装 DSH，或把可用 node.exe 放到上述路径。",
        )
    if not install.pnpm_cjs:
        ctx.add(
            "I007", Severity.PROBLEM, "内置 pnpm 缺失",
            "未找到 resources/runtime/*/dependencies/pnpm/bin/pnpm.cjs，插件无法安装/更新/修复。",
            category="install",
            manual="重新安装 DSH；pnpm 由安装包提供，不从网络补。",
        )
    if install.declared_node and install.runtime_node and install.declared_node != install.runtime_node:
        ctx.add(
            "I008", Severity.NOTICE, "运行时 Node 版本与声明不一致",
            f"versions.json 声明 {install.declared_node}，runtime.json 记录 {install.runtime_node}。",
            category="install",
            evidence=f"node.exe={install.node_exe}",
        )
    if install.desktop_version and install.version and util.compare_version(install.version, install.desktop_version) < 0:
        ctx.add(
            "I009", Severity.NOTICE, "版本文件与 desktop 版本不一致",
            f"version 文件是 {install.version}，runtime.json 里的 desktopVersion 是 {install.desktop_version}，"
            "说明安装被部分覆盖过。",
            category="install",
            manual="重新安装可让两者归一。",
        )


# --------------------------------------------------------------------- Profile


def check_profile(ctx: Context) -> None:
    profile = ctx.profile
    if not profile.exists:
        ctx.add(
            "P001", Severity.CRITICAL, "Profile 目录不存在",
            f"找不到 {profile.dir}。DSH 启动时会新建空 profile，此前的插件配置不会自动回来。",
            category="profile",
            manual="如果之前备份过 profile，解压回该路径；否则让 DSH 启动一次生成默认 profile，再重新装插件。",
        )
        return

    ctx.add("P900", Severity.INFO, "Profile 已识别",
            f"{profile.name} @ {profile.dir}", category="profile")

    if ctx.pkg is None:
        severity = Severity.CRITICAL if not profile.package_json.is_file() else Severity.CRITICAL
        ctx.add(
            "P002" if not profile.package_json.is_file() else "P003",
            severity,
            "Profile 的 package.json 不可用" if profile.package_json.is_file() else "Profile 的 package.json 缺失",
            "该文件描述 profile 名称、依赖与启用列表；不可用时 DSH 会退回默认 profile，插件全部消失。",
            category="profile",
            evidence=ctx.pkg_error,
            fix=FixSpec("restore_package_json", "从备份恢复 package.json", Risk.MEDIUM,
                        needs=ctx.needs_pnpm())
            if _has_backup(ctx) else None,
            manual="没有可用备份时：把 profile 目录里 package.json 的损坏内容贴给 agent（生成交接包即可），"
                   "或手动写回 {\"name\":\"dsh-profile-<名字>\",\"private\":true,\"dsh\":{\"profile\":{\"bundles\":[]}}} 后重新装插件。",
        )
        return

    if ctx.pkg.get("dsh") is None or not isinstance((ctx.pkg.get("dsh") or {}).get("profile"), dict):
        ctx.add(
            "P004", Severity.PROBLEM, "package.json 缺少 dsh.profile 段",
            "DSH 从这里读启用列表；缺失时插件不会加载。",
            category="profile",
            fix=FixSpec("bootstrap_bundles", "补齐 dsh.profile.bundles 结构", Risk.MEDIUM),
            manual="补齐后需要重新安装插件才会生效。",
        )

    if not isinstance(ctx.pkg.get("name"), str) or not ctx.pkg.get("name"):
        ctx.add(
            "P010", Severity.NOTICE, "package.json 缺少 name 字段",
            "pnpm 安装时需要合法包名；缺失会导致 install 失败。",
            category="profile",
            fix=FixSpec("bootstrap_bundles", "补齐 name 与 dsh.profile 段", Risk.MEDIUM),
        )

    _check_bundles(ctx)
    _check_deps_installed(ctx)
    _check_lock(ctx)
    _check_patch(ctx)
    _check_orphans(ctx)


def _has_backup(ctx: Context) -> bool:
    for candidate in (ctx.profile.package_json.with_suffix(".json.bak"),
                      ctx.profile.dir / "package.json.bak"):
        if candidate.is_file():
            return True
    return False


def _check_bundles(ctx: Context) -> None:
    seen: dict[str, int] = {}
    for name in ctx.bundles:
        seen[name] = seen.get(name, 0) + 1
    duplicates = [name for name, count in seen.items() if count > 1]
    if duplicates:
        ctx.add(
            "P014", Severity.PROBLEM, "启用列表存在重复项",
            "同一个插件在 dsh.profile.bundles 里出现多次，可能导致重复加载或补丁错位。",
            category="profile",
            evidence=", ".join(duplicates),
            fix=FixSpec("dedupe_bundles", "去重启用列表", Risk.LOW),
        )

    builtin_missing: list[str] = []
    unresolved: list[str] = []
    link_broken: list[str] = []
    for name in dict.fromkeys(ctx.bundles):
        where, path = ctx.resolve(name)
        spec = ctx.deps.get(name, "")
        if where is None:
            if spec.startswith("link:"):
                target = Path(spec[5:].strip())
                if not target.exists():
                    link_broken.append(f"{name} → {target}")
                else:
                    unresolved.append(name)
            elif spec.startswith("file:"):
                tarball = Path(spec[5:].strip())
                if tarball.exists():
                    unresolved.append(name)
                else:
                    link_broken.append(f"{name} → {tarball}")
            else:
                unresolved.append(name)
            continue
        if where == "install":
            continue
        assert path is not None
        data = ctx.packages.get(name, {}).get("data")
        if not isinstance(data, dict):
            unresolved.append(name)

    if unresolved:
        ctx.add(
            "P005", Severity.CRITICAL, "启用的插件无法解析",
            "这些名字在 dsh.profile.bundles 里，但既不在 profile 的 node_modules，也不在安装包里。"
            "DSH 启动时会跳过它们，表现为插件图标消失或功能静默失效。日志里的原文是 "
            '"cannot resolve profile bundle ... run \'dsh plugin --profile <name> install\'"。',
            category="profile",
            evidence=", ".join(sorted(set(unresolved))),
            fix=FixSpec("reinstall_package", "重新安装这些插件", Risk.MEDIUM,
                        params={"names": sorted(set(unresolved))}, needs=ctx.needs_pnpm()),
            manual="若插件来自本地目录或 tarball 且源已消失，只能改回可解析的来源或从启用列表移除。",
        )

    if link_broken:
        ctx.add(
            "P008", Severity.CRITICAL, "本地来源插件指向的路径不存在",
            "这些依赖用 link:/file: 指向本机路径，目标已经不在，pnpm 每次 install 都会失败。",
            category="profile",
            evidence="; ".join(link_broken),
            fix=FixSpec("drop_bundle", "从依赖与启用列表中移除", Risk.MEDIUM,
                        params={"names": [item.split(" → ")[0] for item in link_broken]},
                        needs=ctx.needs_pnpm()),
            manual="若只是目录改名/挪位，先改回原路径再体检。",
        )

    unused = [name for name in ctx.deps if name not in set(ctx.bundles)]
    if unused:
        ctx.add(
            "P006", Severity.NOTICE, "已安装但没有启用的插件",
            "这些包在 dependencies 里，却没写进 dsh.profile.bundles，DSH 不会加载它们。",
            category="profile",
            evidence=", ".join(sorted(unused)),
            fix=FixSpec("add_bundle", "加入启用列表", Risk.MEDIUM, params={"names": sorted(unused)}),
            manual="加入后会真的启用；确认这些插件是你要的再执行。",
        )


def _check_deps_installed(ctx: Context) -> None:
    missing: list[str] = []
    version_drift: list[str] = []
    broken: list[str] = []
    entry_bad: list[str] = []

    for name, spec in sorted(ctx.deps.items()):
        if spec.startswith("link:"):
            target = Path(spec[5:].strip())
            if not target.is_dir():
                continue  # P008 已覆盖
            data, error = _read_package_json(target / "package.json")
            if data is None:
                broken.append(f"{name}（本地目录缺少 package.json：{error}）")
            continue
        if spec.startswith("file:"):
            continue

        pkg_dir = ctx.pkg_dir(name)
        if not pkg_dir.is_dir():
            if not (ctx.layout.asar and ctx.layout.asar.exists(f"{INSTALL_PREFIX}/{name}")):
                missing.append(f"{name}@{spec}")
            continue

        data, error = _read_package_json(pkg_dir / "package.json")
        if data is None:
            broken.append(f"{name}（{error}）")
            continue
        installed = str(data.get("version", ""))
        exact = _exact_version(spec)
        if exact and installed and installed != exact:
            version_drift.append(f"{name}: 声明 {exact} / 实际 {installed}")
        problem = _entry_problem(pkg_dir, data)
        if problem:
            entry_bad.append(f"{name}: {problem}")

    if missing:
        ctx.add(
            "P011", Severity.CRITICAL, "依赖声明了但没装上",
            "package.json 里有这些依赖，node_modules 里没有对应目录。插件在运行时 require 会直接抛错。",
            category="profile",
            evidence=", ".join(missing),
            fix=FixSpec("install_profile", "执行 pnpm install 补齐", Risk.MEDIUM, needs=ctx.needs_pnpm()),
        )
    if broken:
        ctx.add(
            "P012", Severity.PROBLEM, "已安装包的 package.json 损坏",
            "包目录存在但清单文件读不出来，等于半装卸状态。",
            category="profile",
            evidence="; ".join(broken),
            fix=FixSpec("reinstall_package", "重装这些包", Risk.MEDIUM,
                        params={"names": [item.split("（")[0] for item in broken]}, needs=ctx.needs_pnpm()),
        )
    if version_drift:
        ctx.add(
            "P013", Severity.NOTICE, "声明版本与实际安装版本不一致",
            "package.json 写的是精确版本，磁盘上却是另一个版本，通常是上次更新中断留下的。",
            category="profile",
            evidence="; ".join(version_drift),
            fix=FixSpec("install_profile", "按声明版本重新对齐", Risk.MEDIUM, needs=ctx.needs_pnpm()),
        )
    if entry_bad:
        ctx.add(
            "P020", Severity.PROBLEM, "插件入口文件缺失",
            "package.json 指向的入口不存在，加载时会报 MODULE_NOT_FOUND。",
            category="profile",
            evidence="; ".join(entry_bad),
            fix=FixSpec("reinstall_package", "重装这些包", Risk.MEDIUM,
                        params={"names": [item.split(":")[0] for item in entry_bad]}, needs=ctx.needs_pnpm()),
        )

    if not ctx.node_modules.is_dir():
        ctx.add(
            "P015", Severity.CRITICAL, "profile 的 node_modules 不存在",
            "所有插件都要从这里加载；目录整体缺失说明没装过或被人删了。",
            category="profile",
            fix=FixSpec("install_profile", "重新安装依赖", Risk.MEDIUM, needs=ctx.needs_pnpm()),
        )
    elif not (ctx.node_modules / ".modules.yaml").is_file():
        ctx.add(
            "P016", Severity.PROBLEM, "node_modules 缺少 pnpm 标记文件",
            "缺 .modules.yaml 时 pnpm 会认为目录不是自己装的，后续 install 会报错或重装全量。",
            category="profile",
            fix=FixSpec("install_profile", "重新执行 pnpm install", Risk.MEDIUM, needs=ctx.needs_pnpm()),
        )


def _check_lock(ctx: Context) -> None:
    lock = ctx.profile.lock_file
    if not lock.is_file():
        ctx.add(
            "P017", Severity.PROBLEM, "缺少 pnpm-lock.yaml",
            "没有锁文件时每次安装都会重新解析依赖，版本会漂移，插件行为跟着漂。",
            category="profile",
            fix=FixSpec("refresh_lock", "生成锁文件", Risk.LOW, needs=ctx.needs_pnpm()),
        )
        return
    if not ctx.lock_text:
        return
    stale = [name for name in ctx.deps if not ctx.has_lock_entry(name)]
    if stale:
        ctx.add(
            "P018", Severity.PROBLEM, "依赖没有写进锁文件",
            "package.json 有这些依赖，pnpm-lock.yaml 里查不到，说明上次安装没跑完。",
            category="profile",
            evidence=", ".join(sorted(stale)),
            fix=FixSpec("install_profile", "重新 install 让锁文件对齐", Risk.MEDIUM, needs=ctx.needs_pnpm()),
        )


def _check_patch(ctx: Context) -> None:
    path = ctx.profile.patch_file
    if not path.is_file():
        ctx.add(
            "P019", Severity.NOTICE, "缺少 cordis.patch.yml",
            "补丁层文件不存在，插件对核心的补丁不会生效。",
            category="profile",
            fix=FixSpec("reset_patch", "生成空补丁层", Risk.LOW),
        )
        return

    text = ctx.patch_text
    tab_lines = [index + 1 for index, line in enumerate(text.splitlines())
                 if line[: len(line) - len(line.lstrip())].count("\t")]
    if tab_lines:
        ctx.add(
            "P021", Severity.PROBLEM, "补丁层用 Tab 缩进（YAML 不接受）",
            "cordis.patch.yml 是 YAML，缩进里出现 Tab 会让解析直接报错，整个补丁层失效。",
            category="profile",
            evidence=f"第 {', '.join(map(str, tab_lines[:12]))} 行",
            fix=FixSpec("sanitize_patch", "Tab 转空格后备份原文件", Risk.LOW),
        )

    ids = re.findall(r"(?m)^\s*-\s*id:\s*[\"']?([A-Za-z0-9_.:\-/@]+)", text)
    duplicated = sorted({row for row in ids if ids.count(row) > 1})
    if duplicated:
        ctx.add(
            "P022", Severity.PROBLEM, "补丁层存在重复 rowId",
            "同一个 id 出现多次会让补丁互相覆盖，插件表现随机。",
            category="profile",
            evidence=", ".join(duplicated),
            fix=FixSpec("dedupe_patch", "去掉重复条目（保留首个）", Risk.MEDIUM),
        )

    if text.strip() and not text.lstrip().startswith(("-", "[", "#")):
        ctx.add(
            "P023", Severity.PROBLEM, "补丁层不是 YAML 列表",
            "cordis.patch.yml 的顶层必须是列表（每项一条补丁）或空数组。",
            category="profile",
            evidence=util.trim(text.strip(), 120),
            fix=FixSpec("reset_patch", "备份并重建空补丁层", Risk.MEDIUM),
        )


def _check_orphans(ctx: Context) -> None:
    if not ctx.node_modules.is_dir():
        return
    declared = set(ctx.deps) | set(ctx.bundles)
    orphans: list[str] = []
    for name in _installed_names(ctx.node_modules):
        if name in declared:
            continue
        if name.startswith("@deepseek-ai/"):
            continue  # 由安装包提供
        if ctx.has_lock_entry(name):
            continue
        entry = ctx.packages.get(name)
        if not entry or not isinstance(entry.get("data"), dict):
            continue
        orphans.append(name)
    if orphans:
        ctx.add(
            "P024", Severity.NOTICE, "node_modules 里有未声明的残留插件",
            "这些包既不在 dependencies 也不在锁文件里，属于历史安装的残留（常见于安装被取消）。"
            "它们不会自动加载，但会占空间，也可能被误当成已安装。",
            category="profile",
            evidence=", ".join(orphans),
            fix=FixSpec("prune_modules", "移入备份并删除这些目录", Risk.LOW, params={"names": orphans}),
        )

    link_deps = [name for name, spec in ctx.deps.items() if spec.startswith("link:")]
    if link_deps and not ctx.layout.local_plugins.is_dir():
        ctx.add(
            "P025", Severity.CRITICAL, "本地插件目录不存在",
            f"有 {len(link_deps)} 个插件用 link: 指向 {ctx.layout.local_plugins}，但该目录不存在。",
            category="profile",
            evidence=", ".join(link_deps),
            fix=FixSpec("create_local_plugins", "创建本地插件目录", Risk.LOW),
        )


# ------------------------------------------------------------------ 市场状态


def check_market(ctx: Context) -> None:
    market = ctx.profile.market_dir
    if ctx.market_error:
        ctx.add(
            "M006", Severity.PROBLEM, "插件市场状态文件损坏",
            ".dsh-market/state.json 解析失败，市场页会读不到已安装/损坏记录。",
            category="market",
            evidence=ctx.market_error,
            fix=FixSpec("reset_market_state", "备份并重建最小状态", Risk.MEDIUM),
        )

    state = ctx.market_state or {}
    broken = state.get("brokenPlugins")
    if isinstance(broken, dict) and broken:
        installed = [name for name in broken if (ctx.pkg_dir(name) / "package.json").is_file()]
        absent = [name for name in broken if name not in installed]
        if installed:
            ctx.add(
                "M004", Severity.PROBLEM, "市场标记为损坏但目录还在",
                "这些包在 brokenPlugins 里有记录，磁盘上却存在，属于半装卸：市场显示不可用，"
                "加载时又可能因缺文件失败。",
                category="market",
                evidence="; ".join(
                    f"{name}：{broken[name].get('reason', '?') if isinstance(broken[name], dict) else '?'}"
                    for name in installed
                ),
                fix=FixSpec("reinstall_package", "重装并清除损坏标记", Risk.MEDIUM,
                            params={"names": installed, "clear_broken": True}, needs=ctx.needs_pnpm()),
            )
        if absent:
            ctx.add(
                "M003", Severity.NOTICE, "市场残留的损坏记录（包已不存在）",
                "brokenPlugins 里的包在磁盘上已不存在，记录本身没有害处，但会让市场一直显示异常。",
                category="market",
                evidence=", ".join(absent),
                fix=FixSpec("clear_broken", "清除这些记录", Risk.LOW, params={"names": absent}),
            )

    install_times = state.get("installTimes")
    if isinstance(install_times, dict) and install_times:
        known = set(ctx.deps) | set(ctx.bundles)
        orphan_times = [name for name in install_times if name not in known]
        if orphan_times:
            ctx.add(
                "M005", Severity.NOTICE, "安装时间表里有已删除的插件",
                "installTimes 记录会让市场把没装的包显示成已安装状态。",
                category="market",
                evidence=", ".join(sorted(orphan_times)),
                fix=FixSpec("prune_install_times", "清理这些条目", Risk.LOW,
                            params={"names": sorted(orphan_times)}),
            )

    if ctx.pending_error:
        ctx.add(
            "M007", Severity.PROBLEM, "待更新队列文件损坏",
            ".dsh-market/pending-updates.json 解析失败，更新流程会卡在“进行中”。",
            category="market",
            evidence=ctx.pending_error,
            fix=FixSpec("clear_pending", "备份并重置待更新队列", Risk.MEDIUM),
        )

    pending = ctx.pending or {}
    if isinstance(pending, dict) and pending:
        stuck = []
        stale = []
        for name, record in pending.items():
            if not isinstance(record, dict):
                continue
            step = str(record.get("step", ""))
            attempts = int(record.get("attempts") or 0)
            if step in ("installing", "updating", "downloading") and attempts >= 2:
                stuck.append(f"{name}（{record.get('from', '?')}→{record.get('to', '?')}，第 {attempts} 次）")
            elif name not in ctx.deps and name not in ctx.bundles:
                stale.append(name)
        if stuck:
            ctx.add(
                "M001", Severity.PROBLEM, "更新队列卡死",
                "这些插件停在 installing 步骤且已重试多次，市场会把它们显示成永远在更新中，"
                "后续对同一插件的安装也会被挡住。",
                category="market",
                evidence="; ".join(stuck),
                fix=FixSpec("clear_pending", "清除卡死记录", Risk.LOW,
                            params={"names": [item.split("（")[0] for item in stuck]}),
            )
        if stale:
            ctx.add(
                "M002", Severity.NOTICE, "待更新队列里有已不存在的插件",
                "这些包不在依赖也不在启用列表，却还排在更新队列里。",
                category="market",
                evidence=", ".join(stale),
                fix=FixSpec("clear_pending", "清除这些记录", Risk.LOW, params={"names": stale}),
            )


# -------------------------------------------------------------------- 运行环境


def check_environment(ctx: Context) -> None:
    processes = rt.find_dsh_processes()
    ctx.process_pids = {p.pid for p in processes}
    listeners = rt.listening_ports()
    owned = [(port, addr, pid) for port, addr, pid in listeners if pid in ctx.process_pids]
    ctx.process_ports = sorted({(port, addr) for port, addr, _pid in owned})
    ctx.web_port = rt.web_url_port()
    web_hits = [row for row in listeners if ctx.web_port and row[0] == ctx.web_port]
    port_text = "、".join(f"{addr}:{port}" for port, addr in ctx.process_ports[:6])
    pid_text = "; ".join(f"PID {p.pid}" for p in processes[:8])

    if web_hits:
        port, addr, pid = web_hits[0]
        if pid in ctx.process_pids:
            owner = f"PID {pid}，进程名匹配到 DSH"
        else:
            owner = f"PID {pid}，进程名未匹配到 DSH，按端口归属判定"
        ctx.add(
            "R001", Severity.INFO, "DSH 正在运行",
            f"Web 服务已监听 {addr}:{port}（{owner}）。"
            f"另有 {len(processes)} 个以 DSH 命名的进程"
            + (f"，监听 {port_text}" if port_text else "")
            + "。修复类操作建议先退出程序，避免文件被占用。",
            category="runtime",
            evidence=pid_text or f"PID {pid}",
        )
    elif processes:
        ctx.add(
            "R001", Severity.NOTICE, "DSH 进程在跑，但没发现监听端口",
            f"检测到 {len(processes)} 个 DSH 进程，但没有对应的 LISTENING 端口。"
            "可能是正在启动、已经卡死，或者 Web 服务被关掉了（此时界面打开也是空白）。",
            category="runtime",
            evidence=pid_text,
            manual="如果界面打不开，结束这些进程后重新启动 DSH；若反复出现，按交接包排查启动日志。",
        )
    else:
        ctx.add("R002", Severity.INFO, "DSH 当前未运行", "可以放心执行修复。", category="runtime")

    probe = [ctx.profile.dir, ctx.profile.home]
    for path in probe:
        if path.is_dir() and not util.is_writable_dir(path):
            ctx.add(
                "R003", Severity.CRITICAL, "目录不可写",
                f"{path} 无法写入，安装/更新/修复都会失败。"
                "（只读介质、受限沙箱、被杀软锁定的目录都会触发这一条。）",
                category="runtime",
                evidence=str(path),
                manual="检查目录是否只读、是否被杀软/同步盘占用，或当前账户是否有写权限。",
            )
            break

    free = util.free_space_gb(ctx.profile.dir if ctx.profile.exists else paths.data_dir())
    if free is not None and free < 2:
        ctx.add(
            "R004", Severity.PROBLEM, "磁盘空间不足",
            f"剩余 {free:.1f} GB。一次插件安装峰值需要 1-2 GB。",
            category="runtime",
            manual="清理磁盘后重试。",
        )


# ------------------------------------------------------------------------ 日志


def check_logs(ctx: Context) -> None:
    market = ctx.profile.market_dir
    if not market.is_dir():
        return

    drains = util.iter_ndjson_tail(market / "drain.ndjson", 300)
    failures = [row for row in drains
                if str(row.get("state", "")).lower() in ("failed", "error", "aborted", "cancelled")]
    if failures:
        last = failures[-1]
        ctx.add(
            "L001", Severity.PROBLEM, "最近的安装/更新有失败记录",
            f"drain.ndjson 里有 {len(failures)} 条失败，最后一条是 "
            f"{last.get('kind', '?')} {last.get('name', '?')} → {last.get('state', '?')}。",
            category="logs",
            evidence=json.dumps(failures[-3:], ensure_ascii=False)[:600],
            manual="失败原因通常在 .plugin-manager/logs/<最新>/pnpm.log 里，交接包会带上。",
        )

    logs = util.iter_ndjson_tail(market / "log.ndjson", 300)
    errors = [row for row in logs if str(row.get("level", "")).lower() in ("error", "fatal")]
    if errors:
        ctx.add(
            "L002", Severity.NOTICE, "市场日志里有错误",
            f"最近 300 条日志中有 {len(errors)} 条 error 级别记录。",
            category="logs",
            evidence=json.dumps(errors[-2:], ensure_ascii=False)[:600],
        )

    plugin_logs = ctx.profile.dir / ".plugin-manager" / "logs"
    if plugin_logs.is_dir():
        try:
            operations = sorted((p for p in plugin_logs.iterdir() if p.is_dir()),
                                key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            operations = []
        if operations:
            latest = operations[0]
            pnpm_log = latest / "pnpm.log"
            lines = util.tail_lines(pnpm_log, 120)
            text = "\n".join(lines)
            bad = [line for line in lines if "ERR_PNPM" in line or line.lstrip().startswith("ERR!")]
            if bad:
                ctx.add(
                    "L003", Severity.PROBLEM, "最近一次插件操作 pnpm 报错",
                    f"{latest.name}/pnpm.log 里有 pnpm 错误，插件可能没装完。",
                    category="logs",
                    evidence=util.trim(bad[-1], 300),
                )
            elif "peer dependencies" in text:
                ctx.add(
                    "L004", Severity.NOTICE, "最近一次安装有 peer 依赖警告",
                    "pnpm 报了 Issues with peer dependencies found，通常不致命，但可能让插件行为异常。",
                    category="logs",
                    evidence=util.trim(next((l for l in lines if "peer dependencies" in l), ""), 200),
                )
            if any("ELIFECYCLE" in line or "gyp ERR" in line for line in lines):
                ctx.add(
                    "L005", Severity.PROBLEM, "插件原生模块构建失败",
                    "日志里有构建脚本失败记录，带原生模块的插件会加载失败。",
                    category="logs",
                    evidence=latest.name,
                )


# ------------------------------------------------------------------------ 入口


CHECKS: list[tuple[str, Callable[[Context], None]]] = [
    ("安装", check_install),
    ("Profile", check_profile),
    ("插件市场", check_market),
    ("运行环境", check_environment),
    ("日志", check_logs),
]


def inspect(layout: paths.Layout, deep: bool = False, offline: bool = False,
            progress: Callable[[str], None] | None = None) -> Context:
    """跑完整套体检，返回带 report 的 Context（修复动作需要它）。"""
    ctx = build_context(layout, deep=deep, offline=offline, progress=progress)
    ctx.report.env = {
        "install": layout.install.to_dict(),
        "profile": layout.profile.to_dict(),
        "bundles": ctx.bundles,
        "dependencyCount": len(ctx.deps),
        "installedCount": len(ctx.packages),
        "tool": {"version": _tool_version(), "python": sys.version.split()[0]},
        "platform": rt.platform_tag(),
    }
    for label, check in CHECKS:
        ctx.say(f"检查：{label}")
        try:
            check(ctx)
        except Exception as exc:  # 单项异常不影响整体体检
            ctx.report.errors.append(f"{label} 检查异常: {type(exc).__name__}: {exc}")
    ctx.report.close()
    return ctx


def run(layout: paths.Layout, deep: bool = False, offline: bool = False,
        progress: Callable[[str], None] | None = None) -> Report:
    return inspect(layout, deep=deep, offline=offline, progress=progress).report


def load_dependencies(profile: paths.ProfileInfo) -> dict[str, str]:
    data, _ = _read_package_json(profile.package_json)
    if not data:
        return {}
    deps = data.get("dependencies")
    return {str(k): str(v) for k, v in deps.items()} if isinstance(deps, dict) else {}


def load_bundles(profile: paths.ProfileInfo) -> list[str]:
    data, _ = _read_package_json(profile.package_json)
    if not data:
        return []
    section = data.get("dsh")
    if not isinstance(section, dict):
        return []
    profile_section = section.get("profile")
    if not isinstance(profile_section, dict):
        return []
    raw = profile_section.get("bundles")
    if not isinstance(raw, list):
        return []
    return [str(x) for x in raw if isinstance(x, (str, int, float))]


def _tool_version() -> str:
    from . import TOOL_VERSION

    return TOOL_VERSION
