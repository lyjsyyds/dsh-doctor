"""交接包：把无法脚本修复的问题整理成别的 agent 能直接吃的目录 + zip。"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import TOOL_NAME, TOOL_VERSION, paths, util
from .checks import Context
from .findings import LABEL, Report, Severity
from .repair import RepairOutcome

EXCLUDE_NAMES = {
    ".credentials.yaml",
    "credentials.json",
    "relay.json",
    "relay-device-credentials.json",
    "auth.json",
}
EXCLUDE_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".kdbx"}
EXCLUDE_KEYWORDS = ("credential", "secret", "session", "token")


@dataclass
class HandoffPackage:
    directory: Path
    zip_path: Path | None
    files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "directory": str(self.directory),
            "zip": str(self.zip_path) if self.zip_path else None,
            "files": self.files,
        }


def _safe(name: str) -> bool:
    lowered = name.lower()
    if lowered in EXCLUDE_NAMES:
        return False
    if any(lowered.endswith(suffix) for suffix in EXCLUDE_SUFFIXES):
        return False
    return not any(keyword in lowered for keyword in EXCLUDE_KEYWORDS)


def _copy_text(src: Path, dest: Path, max_bytes: int = 2_000_000, redact: bool = True) -> bool:
    if not src.is_file() or not _safe(src.name):
        return False
    try:
        text = util.read_text(src, limit=max_bytes)
    except OSError:
        return False
    if redact:
        text = util.redact_text(text)
    dest.parent.mkdir(parents=True, exist_ok=True)
    util.write_text_atomic(dest, text if text.endswith("\n") else text + "\n")
    return True


def _copy_tail(src: Path, dest: Path, lines: int = 300) -> bool:
    if not src.is_file() or not _safe(src.name):
        return False
    tail = util.tail_lines(src, lines)
    if not tail:
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    util.write_text_atomic(dest, util.redact_text("\n".join(tail)) + "\n")
    return True


def _lock_summary(text: str, limit: int = 260) -> str:
    if not text:
        return "(无锁文件)"
    lines = text.splitlines()
    out: list[str] = []
    in_packages = False
    for line in lines:
        if line.startswith("importers:"):
            in_packages = False
            out.append(line)
            continue
        if line.startswith(("packages:", "snapshots:")):
            in_packages = True
            out.append(line + "  # 以下省略")
            break
        out.append(line)
        if len(out) >= limit:
            out.append("# ... 已截断")
            break
    if in_packages is False and len(out) >= limit:
        out.append("# ... 已截断")
    return "\n".join(out)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _finding_block(report: Report) -> str:
    if not report.findings:
        return "无。\n"
    lines: list[str] = []
    for finding in report.findings:
        header = f"### [{finding.id}] {finding.title}（{LABEL.get(finding.severity, finding.severity)}）"
        lines.append(header)
        lines.append(f"- 状态：{'已修复' if finding.fixed else '待处理'}")
        lines.append(f"- 分类：{finding.category or '-'}")
        lines.append("- 判据：" + finding.detail.replace("\n", " "))
        if finding.evidence:
            lines.append("- 证据：`" + util.trim(util.redact_line(finding.evidence), 500) + "`")
        if finding.fix:
            lines.append(f"- 脚本修复路径：{finding.fix.label}（动作 `{finding.fix.action}`，"
                         f"参数 {json.dumps(finding.fix.params, ensure_ascii=False)}）")
        if finding.manual:
            lines.append("- 人工/agent 处置：" + finding.manual.replace("\n", " "))
        if finding.refs:
            lines.append("- 相关文件：" + ", ".join(f"`{r}`" for r in finding.refs))
        lines.append("")
    return "\n".join(lines)


def _outcome_block(outcomes: list[RepairOutcome]) -> str:
    if not outcomes:
        return "本次没有执行自动修复。\n"
    lines: list[str] = []
    for outcome in outcomes:
        mark = "成功" if outcome.ok else "失败"
        lines.append(f"- `{outcome.action}`（{outcome.label}）：{mark} —— {outcome.message}")
        if outcome.backup_dir:
            lines.append(f"  - 备份：`{outcome.backup_dir}`")
    return "\n".join(lines) + "\n"


def _open_items(report: Report) -> str:
    blocked = [f for f in report.findings if not f.fixed and (f.manual or not f.fix)]
    if not blocked:
        return "无。所有发现项都有脚本修复路径或已消除。\n"
    lines = []
    for finding in blocked:
        lines.append(f"- [{finding.id}] {finding.title}")
        if finding.manual:
            lines.append(f"  - 原因：{finding.manual}")
    return "\n".join(lines) + "\n"


def build(ctx: Context, report: Report, outcomes: list[RepairOutcome] | None = None,
          out_root: Path | None = None) -> HandoffPackage:
    layout = ctx.layout
    root = out_root or paths.reports_dir()
    name = f"handoff-{util.stamp()}-{ctx.profile.name}"
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)

    produced: list[str] = []

    def record(rel: str) -> None:
        produced.append(rel)

    # ---------------------------------------------------------------- 诊断数据
    util.write_json_atomic(directory / "diagnostics.json", report.to_dict())
    record("diagnostics.json")

    # ---------------------------------------------------------------- 环境快照
    env_lines = [
        f"{TOOL_NAME} {TOOL_VERSION}",
        f"生成时间: {util.now_iso()}",
        f"操作系统: {sys.platform}",
        "",
        "[安装]",
        f"  根目录: {layout.install.body}",
        f"  version 文件: {layout.install.version or '(缺失)'}",
        f"  desktopVersion: {layout.install.desktop_version or '(缺失)'}",
        f"  app.asar: {layout.install.asar}",
        f"  可执行文件: {layout.install.exe}",
        f"  内置 node: {layout.install.node_exe}",
        f"  内置 pnpm: {layout.install.pnpm_cjs}",
        f"  发现来源: {layout.install.source}",
        "",
        "[Profile]",
        f"  名称: {ctx.profile.name}",
        f"  目录: {ctx.profile.dir}",
        f"  DSH_HOME: {ctx.profile.home}",
        f"  node_modules: {ctx.profile.node_modules}",
        f"  依赖数: {len(ctx.deps)}",
        f"  启用数: {len(ctx.bundles)}",
        "",
        "[环境变量]",
    ]
    for key in ("DSH_HOME", "DSH_INSTALL_DIR", "DSH_PROFILE", "DSH_PROFILE_DIR", "DSH_NODE_EXECUTABLE", "DSH_WEB_URL"):
        env_lines.append(f"  {key}={util.redact_line(os.environ.get(key, ''))}")
    util.write_text_atomic(directory / "environment.txt", "\n".join(env_lines) + "\n")
    record("environment.txt")

    # -------------------------------------------------------------------- 附件
    files_dir = directory / "files"
    if _copy_text(ctx.profile.package_json, files_dir / "profile-package.json"):
        record("files/profile-package.json")
    if _copy_text(ctx.profile.patch_file, files_dir / "cordis.patch.yml"):
        record("files/cordis.patch.yml")
    if _copy_text(ctx.profile.workspace_file, files_dir / "pnpm-workspace.yaml"):
        record("files/pnpm-workspace.yaml")
    if _copy_text(ctx.profile.node_modules / ".modules.yaml", files_dir / "modules.yaml", redact=False):
        record("files/modules.yaml")
    if ctx.lock_text:
        util.write_text_atomic(files_dir / "pnpm-lock.importers.txt", _lock_summary(ctx.lock_text) + "\n")
        record("files/pnpm-lock.importers.txt")

    market = ctx.profile.market_dir
    if _copy_text(market / "state.json", files_dir / "market-state.json"):
        record("files/market-state.json")
    if _copy_text(market / "pending-updates.json", files_dir / "pending-updates.json"):
        record("files/pending-updates.json")

    logs_dir = directory / "logs"
    if _copy_tail(market / "log.ndjson", logs_dir / "market-log.ndjson", 300):
        record("logs/market-log.ndjson")
    if _copy_tail(market / "drain.ndjson", logs_dir / "market-drain.ndjson", 300):
        record("logs/market-drain.ndjson")

    plugin_logs = ctx.profile.dir / ".plugin-manager" / "logs"
    if plugin_logs.is_dir():
        try:
            operations = sorted((p for p in plugin_logs.iterdir() if p.is_dir()),
                                key=lambda p: p.stat().st_mtime, reverse=True)[:3]
        except OSError:
            operations = []
        for operation in operations:
            for item in operation.iterdir():
                if item.is_file() and item.suffix in (".log", ".json", ".txt", ".ndjson"):
                    if _copy_tail(item, logs_dir / f"{operation.name}-{item.name}", 400):
                        record(f"logs/{operation.name}-{item.name}")

    runtime_dir = layout.install.runtime_dir
    if runtime_dir:
        if _copy_text(runtime_dir / "versions.json", files_dir / "runtime-versions.json", redact=False):
            record("files/runtime-versions.json")
        manifest = runtime_dir / "primary-runtime" / "runtime.json"
        if _copy_text(manifest, files_dir / "runtime-manifest.json", redact=False):
            record("files/runtime-manifest.json")

    # ------------------------------------------------------------------ 目录树
    tree_lines = ["# profile 目录（一层）"]
    try:
        for child in sorted(ctx.profile.dir.iterdir()):
            suffix = "/" if child.is_dir() else f"  {util.human_size(child.stat().st_size)}"
            tree_lines.append(f"{child.name}{suffix}")
    except OSError as exc:
        tree_lines.append(f"(无法列出: {exc})")
    tree_lines.append("")
    tree_lines.append("# node_modules 顶层包")
    try:
        for child in sorted(ctx.profile.node_modules.iterdir()):
            if child.name.startswith("."):
                continue
            if child.name.startswith("@"):
                try:
                    subs = sorted(sub.name for sub in child.iterdir() if sub.is_dir())
                except OSError:
                    subs = []
                tree_lines.append(f"{child.name}/  →  {', '.join(subs[:40])}{' …' if len(subs) > 40 else ''}")
            else:
                tree_lines.append(child.name)
    except OSError as exc:
        tree_lines.append(f"(无法列出: {exc})")
    util.write_text_atomic(directory / "tree.txt", "\n".join(tree_lines) + "\n")
    record("tree.txt")

    # ---------------------------------------------------------------- HANDOFF
    summary = report.summary_line()
    counts = report.by_severity()
    handoff = f"""# DSH 故障交接单

> 由 {TOOL_NAME} {TOOL_VERSION} 自动生成 · {util.now_iso()}
> 交接对象：接手本机 DeepSeek Harness 问题的 agent 或工程师

## 一句话结论

{summary}。最严重级别：{LABEL.get(report.worst, report.worst)}。共 {len(report.unfixed)} 项待处理，其中 {len(report.fixable)} 项本工具可直接脚本修复。

## 环境

| 项 | 值 |
|---|---|
| 安装根 | `{layout.install.body}` |
| DSH 版本 | `{layout.install.version or '?'}`（desktop `{layout.install.desktop_version or '?'}`） |
| Profile | `{ctx.profile.name}` @ `{ctx.profile.dir}` |
| node_modules | `{ctx.profile.node_modules}` |
| 依赖 / 启用 | {len(ctx.deps)} / {len(ctx.bundles)} |
| 内置 node / pnpm | `{layout.install.node_exe}` / `{layout.install.pnpm_cjs}` |

完整环境见 `environment.txt`，机器可读结论见 `diagnostics.json`。

## 问题统计

| 严重 | 数量 |
|---|---|
| 严重 critical | {counts.get(Severity.CRITICAL, 0)} |
| 异常 problem | {counts.get(Severity.PROBLEM, 0)} |
| 提示 notice | {counts.get(Severity.NOTICE, 0)} |

## 逐条明细

{_finding_block(report)}

## 已执行的自动修复

{_outcome_block(outcomes or [])}

## 需要人工或接手 agent 决策的项

{_open_items(report)}

## 附件索引

- `diagnostics.json` —— 结构化体检结果（findings 数组，每条含 id / severity / detail / evidence / fix）
- `environment.txt` —— 环境快照
- `tree.txt` —— profile 与 node_modules 的目录结构
- `files/` —— 关键配置文件副本（已脱敏，凭据类文件不会出现在这里）
- `logs/` —— 插件市场日志与 pnpm 日志尾部（已脱敏）

## 给接手方的操作约定

1. **先看 `diagnostics.json`**：`findings[].fix` 为 null 且 `manual` 非空的项，才是需要外部判断的；其余都有确定的修复路径。
2. **改动前先备份**：`{paths.backups_dir()}` 下已有本工具每次修复前的快照，目录名形如 `YYYYmmdd-HHMMSS-<动作名>/files/`。手工改动建议同样先复制一份进去。
3. **不要用官方 CLI 改 desktop profile**：`dsh --profile {ctx.profile.name} --dump-config` 会直接报
   `profile "{ctx.profile.name}" is managed exclusively by the Electron application`，这条路是死的。
   要装/卸插件，用 profile 目录内的 pnpm：
   `"{layout.install.node_exe}" "{layout.install.pnpm_cjs}" install --dir "{ctx.profile.dir}" --no-frozen-lockfile`
4. **验证修好没有**：重新跑一次体检即可（`DSHDoctor.exe scan`）。判据是：severity=critical/problem 的项清零，且 `P005 启用的插件无法解析` 不再出现。
5. **不要删除的文件**：`package.json`、`cordis.patch.yml`、`pnpm-lock.yaml` 是插件树的骨架，删了要重装全部插件。
6. 如需把本单结论回写：把 `diagnostics.json` 里对应 finding 的 `id` 带上，便于和本工具下一次体检对齐。

---
生成器：{TOOL_NAME} v{TOOL_VERSION}
"""
    util.write_text_atomic(directory / "HANDOFF.md", handoff)
    record("HANDOFF.md")

    # ------------------------------------------------------------------ 清单
    manifest = {
        "generatedAt": util.now_iso(),
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "files": {},
    }
    for rel in produced:
        target = directory / rel
        if target.is_file():
            manifest["files"][rel] = {"bytes": target.stat().st_size, "sha256": _sha256(target)}
    util.write_json_atomic(directory / "MANIFEST.json", manifest)
    produced.append("MANIFEST.json")

    zip_path = directory.with_suffix(".zip")
    try:
        util.zip_dir(directory, zip_path)
    except OSError:
        zip_path = None

    return HandoffPackage(directory=directory, zip_path=zip_path, files=produced)
