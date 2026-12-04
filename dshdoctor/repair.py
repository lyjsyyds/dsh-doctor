"""修复动作：每个动作先备份、再改、再校验；失败自动回滚 package.json。"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import paths, util
from .checks import Context
from .findings import Risk

Log = Callable[[str], None]


class RepairError(Exception):
    pass


@dataclass
class RepairOutcome:
    action: str
    label: str
    ok: bool
    message: str
    log: list[str] = field(default_factory=list)
    backup_dir: Path | None = None

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "label": self.label,
            "ok": self.ok,
            "message": self.message,
            "backupDir": str(self.backup_dir) if self.backup_dir else None,
        }


Handlers: dict[str, tuple[str, str, Callable[[Context, dict, Log], str]]] = {}


def action(key: str, label: str, risk: str = Risk.LOW):
    def wrap(fn: Callable[[Context, dict, Log], str]):
        Handlers[key] = (label, risk, fn)
        return fn

    return wrap


def describe(key: str) -> tuple[str, str] | None:
    entry = Handlers.get(key)
    return (entry[0], entry[1]) if entry else None


# ---------------------------------------------------------------------- 公共件


def _backup_root(action_key: str) -> Path:
    root = paths.backups_dir() / f"{util.stamp()}-{action_key}"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _backup_file(ctx: Context, path: Path, root: Path) -> None:
    if path.is_file():
        util.backup_file(path, root, label="files")


def _load_pkg(ctx: Context) -> dict[str, Any]:
    if ctx.pkg is None:
        raise RepairError("profile 的 package.json 不可用，先用「恢复 package.json」那一步")
    return json.loads(json.dumps(ctx.pkg))  # 深拷贝，避免污染 context


def _save_pkg(ctx: Context, data: dict[str, Any], root: Path) -> None:
    _backup_file(ctx, ctx.profile.package_json, root)
    util.write_json_atomic(ctx.profile.package_json, data)


def _bundles_of(data: dict[str, Any]) -> list[str]:
    section = data.setdefault("dsh", {}).setdefault("profile", {})
    raw = section.get("bundles")
    if not isinstance(raw, list):
        raw = []
        section["bundles"] = raw
    return [str(x) for x in raw]


def _pnpm_cmd(ctx: Context, *args: str) -> list[str]:
    base = ctx.layout.pnpm_cmd()
    if not base:
        raise RepairError("内置 pnpm 不可用（安装目录里的 runtime 缺失）")
    return base + list(args) + ["--dir", str(ctx.profile.dir), "--config.confirmModulesPurge=false"]


def _pnpm(ctx: Context, args: list[str], log: Log, timeout: float = 900) -> util.RunResult:
    cmd = _pnpm_cmd(ctx, *args)
    log("$ " + " ".join(cmd))
    result = util.run(cmd, cwd=ctx.profile.dir, timeout=timeout)
    tail = result.combined.splitlines()[-25:]
    for line in tail:
        log("  " + util.redact_line(line))
    if result.timed_out:
        raise RepairError(f"pnpm {' '.join(args)} 超时（{int(timeout)} 秒）")
    if result.rc != 0:
        raise RepairError(f"pnpm {' '.join(args)} 失败（exit {result.rc}）：{util.trim(result.combined[-400:], 400)}")
    return result


def _registry_args(ctx: Context) -> list[str]:
    config = load_config()
    registry = config.get("registry") or ""
    return [f"--registry={registry}"] if registry else []


def load_config() -> dict[str, Any]:
    path = paths.data_dir() / "config.json"
    if not path.is_file():
        return {"registry": "", "note": "registry 留空表示沿用 profile 自带配置"}
    try:
        data = util.read_json(path)
        return data if isinstance(data, dict) else {}
    except util.JsonError:
        return {}


def save_config(config: dict[str, Any]) -> None:
    util.write_json_atomic(paths.data_dir() / "config.json", config)


# ------------------------------------------------------------------ package.json


@action("bootstrap_bundles", "补齐 package.json 结构", Risk.MEDIUM)
def _bootstrap(ctx: Context, params: dict, log: Log) -> str:
    if ctx.pkg is None:
        data: dict[str, Any] = {"name": f"dsh-profile-{ctx.profile.name}", "private": True}
        root = _backup_root("bootstrap_bundles")
        _save_pkg(ctx, data, root)
        ctx.pkg = data
        log("已创建最小 package.json")
    data = _load_pkg(ctx)
    changed: list[str] = []
    if not isinstance(data.get("name"), str) or not data.get("name"):
        data["name"] = f"dsh-profile-{ctx.profile.name}"
        changed.append("name")
    if "private" not in data:
        data["private"] = True
        changed.append("private")
    dsh = data.get("dsh")
    if not isinstance(dsh, dict):
        dsh = data["dsh"] = {}
        changed.append("dsh")
    profile = dsh.get("profile")
    if not isinstance(profile, dict):
        profile = dsh["profile"] = {}
        changed.append("dsh.profile")
    if not isinstance(profile.get("bundles"), list):
        profile["bundles"] = [str(x) for x in ctx.bundles]
        changed.append("dsh.profile.bundles")
    if not changed:
        return "package.json 结构已完整，无需改动"
    root = _backup_root("bootstrap_bundles")
    _save_pkg(ctx, data, root)
    ctx.pkg = data
    return f"已补齐：{', '.join(changed)}"


@action("restore_package_json", "从备份恢复 package.json", Risk.MEDIUM)
def _restore_pkg(ctx: Context, params: dict, log: Log) -> str:
    candidates: list[Path] = []
    for name in ("package.json.bak", "package.json.backup", "package.json.orig"):
        candidate = ctx.profile.dir / name
        if candidate.is_file():
            candidates.append(candidate)
    backup_root = paths.backups_dir()
    if backup_root.is_dir():
        for candidate in sorted(backup_root.glob("*/files/package.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            candidates.append(candidate)
    if not candidates:
        raise RepairError("没找到任何 package.json 备份")
    source = candidates[0]
    try:
        data = util.read_json(source)
    except util.JsonError as exc:
        raise RepairError(f"备份本身不可用：{exc}") from None
    if not isinstance(data, dict):
        raise RepairError("备份内容不是 JSON 对象")
    root = _backup_root("restore_package_json")
    _backup_file(ctx, ctx.profile.package_json, root)
    shutil.copy2(source, ctx.profile.package_json)
    log(f"已从 {source} 恢复")
    return f"已恢复 package.json（来源 {source}）"


@action("dedupe_bundles", "去重启用列表", Risk.LOW)
def _dedupe_bundles(ctx: Context, params: dict, log: Log) -> str:
    data = _load_pkg(ctx)
    bundles = _bundles_of(data)
    deduped = list(dict.fromkeys(bundles))
    if deduped == bundles:
        return "启用列表本来就没有重复项"
    data["dsh"]["profile"]["bundles"] = deduped
    root = _backup_root("dedupe_bundles")
    _save_pkg(ctx, data, root)
    return f"移除 {len(bundles) - len(deduped)} 条重复项"


@action("add_bundle", "加入启用列表", Risk.MEDIUM)
def _add_bundle(ctx: Context, params: dict, log: Log) -> str:
    names = [str(n) for n in params.get("names") or []]
    if not names:
        raise RepairError("没有指定插件名")
    data = _load_pkg(ctx)
    bundles = _bundles_of(data)
    added = [name for name in names if name not in bundles]
    if not added:
        return "这些插件已在启用列表里"
    bundles.extend(added)
    data["dsh"]["profile"]["bundles"] = bundles
    root = _backup_root("add_bundle")
    _save_pkg(ctx, data, root)
    return f"已启用：{', '.join(added)}"


@action("drop_bundle", "从依赖与启用列表移除", Risk.MEDIUM)
def _drop_bundle(ctx: Context, params: dict, log: Log) -> str:
    names = [str(n) for n in params.get("names") or []]
    if not names:
        raise RepairError("没有指定插件名")
    data = _load_pkg(ctx)
    removed: list[str] = []
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for name in names:
            if deps.pop(name, None) is not None:
                removed.append(name)
    bundles = _bundles_of(data)
    data["dsh"]["profile"]["bundles"] = [b for b in bundles if b not in set(names)]
    root = _backup_root("drop_bundle")
    _save_pkg(ctx, data, root)
    log(f"已从 package.json 移除 {', '.join(names)}")
    if ctx.layout.pnpm_cmd():
        try:
            _pnpm(ctx, ["install", "--no-frozen-lockfile", "--reporter=append-only", *_registry_args(ctx)], log)
        except RepairError as exc:
            log(f"后续 pnpm install 未成功（不阻断）：{exc}")
    return f"已移除：{', '.join(names)}"


# -------------------------------------------------------------------- 依赖安装


@action("install_profile", "重新安装 profile 依赖", Risk.MEDIUM)
def _install_profile(ctx: Context, params: dict, log: Log) -> str:
    args = ["install", "--no-frozen-lockfile", "--reporter=append-only", *_registry_args(ctx)]
    if params.get("offline"):
        args.append("--prefer-offline")
    _pnpm(ctx, args, log)
    marker = ctx.profile.node_modules / ".modules.yaml"
    if not marker.is_file():
        raise RepairError("pnpm 返回成功，但 node_modules/.modules.yaml 仍未生成")
    return "依赖已重新安装，pnpm 标记文件已生成"


@action("refresh_lock", "生成/刷新锁文件", Risk.LOW)
def _refresh_lock(ctx: Context, params: dict, log: Log) -> str:
    args = ["install", "--lockfile-only", "--no-frozen-lockfile", "--reporter=append-only", *_registry_args(ctx)]
    _pnpm(ctx, args, log)
    if not ctx.profile.lock_file.is_file():
        raise RepairError("pnpm 返回成功，但 pnpm-lock.yaml 仍未生成")
    return "锁文件已生成"


@action("reinstall_package", "重装插件", Risk.MEDIUM)
def _reinstall_package(ctx: Context, params: dict, log: Log) -> str:
    names = [str(n) for n in params.get("names") or []]
    if not names:
        raise RepairError("没有指定插件名")
    specs: list[str] = []
    skipped: list[str] = []
    for name in names:
        spec = ctx.deps.get(name, "")
        if spec.startswith(("link:", "file:")):
            skipped.append(name)
            continue
        target = f"{name}@{spec}" if spec else name
        if spec.startswith(("^", "~", ">", "<")):
            target = f"{name}@{spec}"
        specs.append(target)
    if skipped:
        log(f"跳过本地来源插件（需要手动处理源路径）：{', '.join(skipped)}")
    if not specs:
        raise RepairError("这些插件都是 link:/file: 来源，脚本无法从注册表重装；请修复源路径或从启用列表移除")

    backup_root = _backup_root("reinstall_package")
    _backup_file(ctx, ctx.profile.package_json, backup_root)
    original = ctx.profile.package_json.read_text(encoding="utf-8")

    args = ["add", *specs, "--reporter=append-only", *_registry_args(ctx)]
    if params.get("offline"):
        args.append("--prefer-offline")
    try:
        _pnpm(ctx, args, log)
    except RepairError:
        log("安装失败，回滚 package.json")
        util.write_text_atomic(ctx.profile.package_json, original)
        raise

    missing = [
        name for name in names
        if name not in skipped and not (ctx.pkg_dir(name) / "package.json").is_file()
    ]
    if missing:
        raise RepairError(f"pnpm 返回成功，但这些包没落地：{', '.join(missing)}")

    if params.get("clear_broken"):
        try:
            _clear_broken_names(ctx, names, log)
        except RepairError as exc:
            log(f"清除损坏标记失败（不影响插件本体）：{exc}")
    return f"已重装：{', '.join(specs)}"


@action("upgrade_package", "升级/切换插件版本", Risk.MEDIUM)
def _upgrade_package(ctx: Context, params: dict, log: Log) -> str:
    name = str(params.get("name") or "").strip()
    version = str(params.get("version") or "latest").strip()
    if not name:
        raise RepairError("没有指定插件名")
    backup_root = _backup_root("upgrade_package")
    _backup_file(ctx, ctx.profile.package_json, backup_root)
    original = ctx.profile.package_json.read_text(encoding="utf-8")

    spec = f"{name}@{version}"
    args = ["add", spec, "--reporter=append-only", *_registry_args(ctx)]
    try:
        _pnpm(ctx, args, log)
    except RepairError:
        log("升级失败，回滚 package.json")
        util.write_text_atomic(ctx.profile.package_json, original)
        raise

    if not (ctx.pkg_dir(name) / "package.json").is_file():
        raise RepairError(f"pnpm 返回成功，但 {name} 没落地")
    return f"已安装 {spec}"


# --------------------------------------------------------------------- 市场状态

def _market_state_path(ctx: Context) -> Path:
    return ctx.profile.market_dir / "state.json"


def _read_market_state(ctx: Context) -> dict[str, Any]:
    path = _market_state_path(ctx)
    if not path.is_file():
        return {}
    try:
        data = util.read_json(path)
    except util.JsonError as exc:
        raise RepairError(f"state.json 无法解析：{exc}") from None
    return data if isinstance(data, dict) else {}


def _write_market_state(ctx: Context, data: dict[str, Any], action_key: str) -> Path:
    root = _backup_root(action_key)
    path = _market_state_path(ctx)
    if path.is_file():
        util.backup_file(path, root, label="files")
    util.write_json_atomic(path, data)
    return root


def _clear_broken_names(ctx: Context, names: list[str], log: Log) -> None:
    data = _read_market_state(ctx)
    broken = data.get("brokenPlugins")
    if not isinstance(broken, dict):
        return
    removed = [name for name in names if broken.pop(name, None) is not None]
    if removed:
        _write_market_state(ctx, data, "clear_broken")
        log(f"已清除损坏标记：{', '.join(removed)}")


@action("clear_broken", "清除损坏标记", Risk.LOW)
def _clear_broken(ctx: Context, params: dict, log: Log) -> str:
    names = [str(n) for n in params.get("names") or []]
    data = _read_market_state(ctx)
    broken = data.get("brokenPlugins")
    if not isinstance(broken, dict) or not broken:
        return "没有损坏标记需要清除"
    targets = names or list(broken)
    removed = [name for name in targets if broken.pop(name, None) is not None]
    if not removed:
        return "没有匹配的损坏标记"
    _write_market_state(ctx, data, "clear_broken")
    return f"已清除：{', '.join(removed)}"


@action("prune_install_times", "清理安装时间表", Risk.LOW)
def _prune_install_times(ctx: Context, params: dict, log: Log) -> str:
    names = [str(n) for n in params.get("names") or []]
    data = _read_market_state(ctx)
    times = data.get("installTimes")
    if not isinstance(times, dict) or not times:
        return "安装时间表为空"
    targets = names or list(times)
    removed = [name for name in targets if times.pop(name, None) is not None]
    if not removed:
        return "没有匹配条目"
    _write_market_state(ctx, data, "prune_install_times")
    return f"已清理：{', '.join(removed)}"


@action("reset_market_state", "重建市场状态文件", Risk.MEDIUM)
def _reset_market_state(ctx: Context, params: dict, log: Log) -> str:
    root = _backup_root("reset_market_state")
    path = _market_state_path(ctx)
    if path.is_file():
        util.backup_file(path, root, label="files")
    util.write_json_atomic(path, {})
    return "市场状态已重置为空对象，重启 DSH 后市场会重新登记"


def _pending_path(ctx: Context) -> Path:
    return ctx.profile.market_dir / "pending-updates.json"


@action("clear_pending", "清理待更新队列", Risk.LOW)
def _clear_pending(ctx: Context, params: dict, log: Log) -> str:
    path = _pending_path(ctx)
    if not path.is_file():
        return "没有待更新队列文件"
    root = _backup_root("clear_pending")
    util.backup_file(path, root, label="files")
    names = [str(n) for n in params.get("names") or []]
    try:
        data = util.read_json(path)
    except util.JsonError:
        util.write_json_atomic(path, {})
        return "队列文件已损坏，已重建为空队列"
    if not isinstance(data, dict):
        util.write_json_atomic(path, {})
        return "队列文件结构异常，已重建为空队列"
    if not names:
        util.write_json_atomic(path, {})
        return f"已清空 {len(data)} 条待更新记录"
    removed = [name for name in names if data.pop(name, None) is not None]
    util.write_json_atomic(path, data)
    return f"已清除 {len(removed)} 条记录" if removed else "没有匹配记录"


# ---------------------------------------------------------------------- 补丁层


def _patch_path(ctx: Context) -> Path:
    return ctx.profile.patch_file


@action("reset_patch", "重建补丁层文件", Risk.MEDIUM)
def _reset_patch(ctx: Context, params: dict, log: Log) -> str:
    path = _patch_path(ctx)
    root = _backup_root("reset_patch")
    if path.is_file():
        util.backup_file(path, root, label="files")
        if path.read_text(encoding="utf-8", errors="replace").strip() not in ("", "[]", "null"):
            log("原文件有内容，已完整备份到数据目录")
    util.write_text_atomic(path, "[]\n")
    return "补丁层已重置为空列表，插件对核心的补丁需要重新生成"


@action("sanitize_patch", "Tab 转空格", Risk.LOW)
def _sanitize_patch(ctx: Context, params: dict, log: Log) -> str:
    path = _patch_path(ctx)
    if not path.is_file():
        raise RepairError("补丁层文件不存在")
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    fixed: list[str] = []
    count = 0
    for line in lines:
        stripped = line.lstrip(" \t")
        indent = line[: len(line) - len(stripped)]
        if "\t" in indent:
            count += 1
            indent = indent.replace("\t", "  ")
        fixed.append(indent + stripped)
    if not count:
        return "没有发现 Tab 缩进"
    root = _backup_root("sanitize_patch")
    util.backup_file(path, root, label="files")
    util.write_text_atomic(path, "\n".join(fixed) + "\n")
    return f"已修正 {count} 行缩进"


@action("dedupe_patch", "去重补丁条目", Risk.MEDIUM)
def _dedupe_patch(ctx: Context, params: dict, log: Log) -> str:
    path = _patch_path(ctx)
    if not path.is_file():
        raise RepairError("补丁层文件不存在")
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    item_indent = None
    for line in lines:
        match = re.match(r"^(\s*)-\s", line)
        if match:
            indent = len(match.group(1))
            item_indent = indent if item_indent is None else min(item_indent, indent)
    if item_indent is None:
        return "补丁层里没有列表项"

    blocks: list[tuple[str | None, list[str]]] = []
    current: list[str] = []
    current_id: str | None = None
    for line in lines:
        starts_item = bool(re.match(rf"^\s{{{item_indent}}}-\s", line))
        if starts_item and current:
            blocks.append((current_id, current))
            current, current_id = [], None
        if starts_item:
            match = re.search(r"^\s*-\s*id:\s*[\"']?([A-Za-z0-9_.:\-/@]+)", line)
            current_id = match.group(1) if match else None
        current.append(line)
    if current:
        blocks.append((current_id, current))

    seen: set[str] = set()
    kept: list[list[str]] = []
    dropped = 0
    for block_id, block in blocks:
        if block_id and block_id in seen:
            dropped += 1
            continue
        if block_id:
            seen.add(block_id)
        kept.append(block)
    if not dropped:
        return "补丁层没有重复 rowId"
    root = _backup_root("dedupe_patch")
    util.backup_file(path, root, label="files")
    util.write_text_atomic(path, "\n".join(line for block in kept for line in block) + "\n")
    return f"已移除 {dropped} 条重复补丁"


# ------------------------------------------------------------------ 目录与清理


@action("prune_modules", "删除未声明的残留插件", Risk.LOW)
def _prune_modules(ctx: Context, params: dict, log: Log) -> str:
    names = [str(n) for n in params.get("names") or []]
    if not names:
        raise RepairError("没有指定要清理的包")
    root = _backup_root("prune_modules")
    removed: list[str] = []
    for name in names:
        target = ctx.pkg_dir(name)
        if not target.is_dir():
            continue
        util.copy_tree_into(target, root / "modules")
        try:
            shutil.rmtree(target, ignore_errors=False)
        except OSError as exc:
            raise RepairError(f"删除 {target} 失败：{exc.strerror or exc}") from None
        removed.append(name)
        log(f"已移除 {name}")
    if not removed:
        return "没有需要清理的目录"
    return f"已备份并移除：{', '.join(removed)}"


@action("create_local_plugins", "创建本地插件目录", Risk.LOW)
def _create_local_plugins(ctx: Context, params: dict, log: Log) -> str:
    target = ctx.layout.local_plugins
    target.mkdir(parents=True, exist_ok=True)
    return f"已创建 {target}，把插件目录放进去后重新执行 install 即可"


# ---------------------------------------------------------------------- 调度


def execute(ctx: Context, action_key: str, params: dict | None = None, log: Log | None = None) -> RepairOutcome:
    entry = Handlers.get(action_key)
    if not entry:
        return RepairOutcome(action_key, action_key, False, f"未知动作：{action_key}")
    label, _risk, fn = entry
    lines: list[str] = []

    def emit(message: str) -> None:
        lines.append(message)
        if log:
            log(message)

    emit(f"[{util.now_iso()}] 动作 {action_key}（{label}）")
    ok = True
    message = ""
    try:
        message = fn(ctx, dict(params or {}), emit)
    except RepairError as exc:
        ok, message = False, str(exc)
    except OSError as exc:
        ok, message = False, f"文件操作失败：{exc.strerror or exc}（{getattr(exc, 'filename', '')}）"
    except Exception as exc:  # 任何未预期异常都要落到结果里
        ok, message = False, f"{type(exc).__name__}: {exc}"

    emit(("完成：" if ok else "失败：") + message)
    outcome = RepairOutcome(action_key, label, ok, message, lines)
    try:
        log_path = paths.logs_dir() / f"repair-{util.stamp()}-{action_key}.log"
        util.write_text_atomic(log_path, "\n".join(lines) + "\n")
    except OSError:
        pass
    return outcome


def execute_many(ctx: Context, items: list[tuple[str, dict]], log: Log | None = None) -> list[RepairOutcome]:
    outcomes: list[RepairOutcome] = []
    for action_key, params in items:
        outcome = execute(ctx, action_key, params, log)
        outcomes.append(outcome)
        if not outcome.ok and action_key in ("install_profile", "reinstall_package"):
            # 依赖层动作失败后再继续后面的动作没有意义
            break
    return outcomes

