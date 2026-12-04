"""命令行入口：scan / fix / update / handoff / diff / env。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import TOOL_NAME, TOOL_VERSION, checks, handoff, paths, repair, updates, util
from .findings import LABEL, ORDER, Report, Risk, Severity

EXIT_OK = 0
EXIT_PROBLEM = 2
EXIT_CRITICAL = 3
EXIT_USAGE = 4


# --------------------------------------------------------------------- 输出
def _tag(severity: str) -> str:
    return f"[{LABEL.get(severity, severity)}]"


def print_report(report: Report, verbose: bool = False) -> None:
    if report.findings:
        print()
        for finding in report.findings:
            print(f"{_tag(finding.severity)} {finding.id}  {finding.title}")
            text = finding.detail if verbose else util.trim(finding.detail.replace("\n", " "), 180)
            if text:
                print(f"        {text}")
            if finding.evidence:
                print(f"        证据: {util.trim(util.redact_line(finding.evidence), 200)}")
            if finding.fixed:
                print("        → 已修复")
            elif finding.fix:
                print(f"        → 可修复：{finding.fix.label}"
                      f"（动作 {finding.fix.action}，风险 {finding.fix.risk}）")
            if finding.manual and (verbose or not finding.fix):
                print(f"        → 人工处置：{util.trim(finding.manual.replace(chr(10), ' '), 220)}")
            if verbose and finding.refs:
                print(f"        相关: {', '.join(finding.refs[:4])}")
            print()

    counts = report.by_severity()
    pieces = [f"{LABEL[s]} {counts[s]}" for s in ORDER if counts.get(s)]
    print(f"结论：{report.summary_line()}" + (f"（{' / '.join(pieces)}）" if pieces else ""))
    if report.errors:
        print(f"体检过程异常 {len(report.errors)} 处：")
        for error in report.errors[:6]:
            print(f"  - {error}")
    actions = report.fixable_actions()
    if actions and not verbose:
        print(f"可自动修复 {len(actions)} 类动作：")
        for key in sorted(actions):
            info = repair.describe(key)
            print(f"  - {key:<20} {info[0] if info else ''}")
        print("  （执行：DSHDoctor.exe fix --all，或图形界面点「修复」）")


def exit_code(report: Report) -> int:
    if report.errors and not report.findings:
        return EXIT_PROBLEM
    worst = report.worst
    if worst == Severity.CRITICAL:
        return EXIT_CRITICAL
    if worst in (Severity.PROBLEM, Severity.NOTICE):
        return EXIT_PROBLEM
    return EXIT_OK


def _progress(text: str) -> None:
    if sys.stderr.isatty():
        sys.stderr.write(f"\r{util.trim(text, 64):<64}")
        sys.stderr.flush()


# --------------------------------------------------------------------- 公共
def _layout(args) -> paths.Layout:
    return paths.Layout.discover(profile_name=getattr(args, "profile", None),
                                 install=getattr(args, "install", None))


def _inspect(args, deep: bool | None = None) -> tuple[paths.Layout, checks.Context]:
    layout = _layout(args)
    if not layout.install.body:
        print("未找到 DeepSeek Harness 安装目录。用 --install <路径> 指定，或设置 DSH_INSTALL_DIR。")
    ctx = checks.inspect(
        layout,
        deep=bool(deep if deep is not None else getattr(args, "deep", False)),
        offline=bool(getattr(args, "offline", False)),
        progress=_progress,
    )
    if sys.stderr.isatty():
        sys.stderr.write("\r" + " " * 64 + "\r")
    return layout, ctx


def _print_header(layout: paths.Layout) -> None:
    install, profile = layout.install, layout.profile
    print(f"{TOOL_NAME} v{TOOL_VERSION}")
    print(f"安装目录: {install.body or '(未找到)'}")
    if install.error:
        print(f"          注意: {install.error}")
    print(f"DSH 版本: {install.version or '?'}   桌面版: {install.desktop_version or '?'}   来源: {install.source}")
    if profile:
        print(f"Profile : {profile.name}  {profile.dir}")
        print(f"          依赖 {len(checks.load_dependencies(profile))} 项，"
              f"启用 {len(checks.load_bundles(profile))} 项")
    else:
        print("Profile : (未找到)")


def _maybe_handoff(args, ctx: checks.Context, outcomes=None) -> None:
    if not getattr(args, "handoff", False):
        return
    package = handoff.build(ctx, ctx.report, outcomes or [])
    print()
    print("交接包已生成：")
    print(f"  目录: {package.directory}")
    if package.zip_path:
        print(f"  压缩: {package.zip_path}")


def _write_json(path: str, report: Report) -> None:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    util.write_json_atomic(target, report.to_dict())
    print(f"体检结果已写入 {target}")


# --------------------------------------------------------------------- scan
def cmd_scan(args) -> int:
    layout, ctx = _inspect(args)
    _print_header(layout)
    print_report(ctx.report, verbose=args.verbose)
    if args.json:
        _write_json(args.json, ctx.report)
    _maybe_handoff(args, ctx)
    return exit_code(ctx.report)


# ---------------------------------------------------------------------- fix
def cmd_fix(args) -> int:
    layout, before_ctx = _inspect(args)
    before = before_ctx.report
    _print_header(layout)
    print_report(before, verbose=args.verbose)

    if args.action:
        if repair.describe(args.action) is None:
            print(f"\n未知动作：{args.action}")
            return EXIT_USAGE
        selected = {args.action: {}}
    else:
        limit = Risk.ORDER.get(args.risk, 1)
        selected = {}
        for finding in before.unfixed:
            spec = finding.fix
            if spec is None:
                continue
            if args.all or Risk.ORDER.get(spec.risk, 1) <= limit:
                selected.setdefault(spec.action, {}).update(spec.params or {})

    if not selected:
        print("\n没有落在该风险等级内的可修复项。用 --all 纳入全部，或 --action <动作名> 指定。")
        if before.fixable_actions():
            print("可选动作：" + ", ".join(sorted(before.fixable_actions())))
        _maybe_handoff(args, before_ctx)
        return exit_code(before)

    if getattr(args, "dry_run", False):
        print(f"\n[dry-run] 将执行 {len(selected)} 个动作，未改动任何文件：")
        for key in selected:
            info = repair.describe(key)
            label, risk = (info if info else (key, ""))
            print(f"  - {key:24s} {label}（风险 {getattr(risk, 'name', risk) or '-'}）")
        return 0

    print(f"\n执行 {len(selected)} 个修复动作…")
    outcomes = repair.execute_many(before_ctx, list(selected.items()), log=None)
    print()
    for outcome in outcomes:
        print(f"[{'OK  ' if outcome.ok else 'FAIL'}] {outcome.label}: {outcome.message}")
        if outcome.backup_dir:
            print(f"        备份: {outcome.backup_dir}")

    after_ctx = checks.inspect(layout, deep=args.deep, offline=True)
    after = after_ctx.report
    gone = {f.id for f in before.findings} - {f.id for f in after.findings}
    print(f"\n复查：消除 {len(gone)} 项，仍有 {len(after.unfixed)} 项。")
    if after.unfixed:
        print_report(after, verbose=args.verbose)

    _maybe_handoff(args, after_ctx, outcomes)
    return exit_code(after)


# ------------------------------------------------------------------- update
def cmd_update(args) -> int:
    if args.offline:
        print("update 需要访问注册表，--offline 下不可用。")
        return EXIT_USAGE
    layout, ctx = _inspect(args)
    _print_header(layout)
    if not layout.profile:
        print("未找到 profile。")
        return EXIT_USAGE

    print("\n查询最新版本…")
    rows = updates.collect(ctx, progress=_progress, include_builtin=args.also_builtin)
    if sys.stderr.isatty():
        sys.stderr.write("\r" + " " * 64 + "\r")
    if not rows:
        print("没有可检查的插件。")
        return EXIT_OK

    width = min(max((len(r.name) for r in rows), default=10), 46)
    print()
    print(f"{'插件'.ljust(width)}  {'当前':<12} {'最新':<12} 状态")
    print("-" * (width + 42))
    for row in rows:
        if row.upgradable:
            status = "可更新"
        elif row.error:
            status = "查询失败"
        elif row.pinned:
            status = "本地/内置来源"
        else:
            status = "已最新"
        print(f"{row.name.ljust(width)}  {row.current or '?':<12} {row.latest or '-':<12} {status}")
        if row.error and not args.quiet:
            print(f"{' ' * width}  ! {util.trim(row.error, 150)}")
        for note in row.notes:
            if not args.quiet:
                print(f"{' ' * width}  · {note}")

    targets = [row for row in rows if row.upgradable]
    if not args.apply:
        print(f"\n共 {len(targets)} 项可更新。加 --apply 执行；升级前会先备份 package.json 与锁文件。")
        return EXIT_OK
    if not targets:
        print("\n没有可执行的更新。")
        return EXIT_OK

    outcomes = []
    for row in targets:
        print(f"\n升级 {row.name}: {row.current} → {row.latest}")
        outcome = updates.apply(ctx, row)
        outcomes.append(outcome)
        print(f"[{'OK  ' if outcome.ok else 'FAIL'}] {outcome.message}")
        if outcome.backup_dir:
            print(f"        备份: {outcome.backup_dir}")

    after_ctx = checks.inspect(layout, deep=args.deep, offline=True)
    after = after_ctx.report
    print()
    print_report(after, verbose=args.verbose)
    _maybe_handoff(args, after_ctx, outcomes)
    return exit_code(after)


# ------------------------------------------------------------------ handoff
def cmd_handoff(args) -> int:
    layout, ctx = _inspect(args)
    _print_header(layout)
    print_report(ctx.report, verbose=args.verbose)
    out_root = Path(args.out).expanduser() if args.out else None
    package = handoff.build(ctx, ctx.report, [], out_root=out_root)
    print()
    print("交接包：")
    print(f"  目录: {package.directory}")
    if package.zip_path:
        print(f"  压缩: {package.zip_path}")
    print(f"  文件: {len(package.files)} 个 —— HANDOFF.md / diagnostics.json / environment.txt / "
          f"tree.txt / files/ / logs/ / MANIFEST.json")
    print()
    print("把 zip 丢给另一个 agent 即可；先看 diagnostics.json 中 fix 为 null 且 manual 非空的项。")
    return EXIT_OK


# --------------------------------------------------------------------- diff
def cmd_diff(args) -> int:
    layout = _layout(args)
    profile = layout.profile
    if not profile:
        print("未找到 profile，无法对比。")
        return EXIT_USAGE
    snapshot = paths.newest_backup_package_json()
    if not snapshot:
        print("还没有备份快照。先跑一次 fix 产生备份，之后再对比。")
        return EXIT_OK
    current = checks.load_dependencies(profile)
    try:
        old = util.read_json(snapshot)
    except util.JsonError as exc:
        print(f"备份文件不可读：{exc}")
        return EXIT_PROBLEM
    old_deps = old.get("dependencies") if isinstance(old, dict) else None
    old_deps = dict(old_deps) if isinstance(old_deps, dict) else {}
    added = sorted(set(current) - set(old_deps))
    removed = sorted(set(old_deps) - set(current))
    changed = sorted(name for name in set(current) & set(old_deps) if current[name] != old_deps[name])

    print(f"对比基准: {snapshot}")
    if not (added or removed or changed):
        print("依赖表与备份完全一致。")
    for name in added:
        print(f"  + {name}@{current[name]}")
    for name in removed:
        print(f"  - {name}@{old_deps[name]}")
    for name in changed:
        print(f"  ~ {name}: {old_deps[name]} → {current[name]}")
    return EXIT_OK


# ---------------------------------------------------------------------- env
def cmd_env(args) -> int:
    layout = _layout(args)
    install, profile = layout.install, layout.profile
    data = {
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION, "dataDir": str(paths.data_dir())},
        "install": {
            "body": str(install.body) if install.body else None,
            "exe": str(install.exe) if install.exe else None,
            "asar": str(install.asar) if install.asar else None,
            "version": install.version,
            "desktopVersion": install.desktop_version,
            "source": install.source,
            "error": install.error,
            "node": str(install.node_exe) if install.node_exe else None,
            "pnpm": str(install.pnpm_cjs) if install.pnpm_cjs else None,
        },
        "profile": None if not profile else {
            "name": profile.name,
            "dir": str(profile.dir),
            "home": str(profile.home),
            "dependencies": len(checks.load_dependencies(profile)),
            "bundles": len(checks.load_bundles(profile)),
            "nodeModules": str(profile.node_modules),
        },
        "registry": repair.load_config().get("registry") or "(默认)",
        "dataDirWritable": util.is_writable_dir(paths.data_dir()),
        "python": sys.version.split()[0],
    }
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return EXIT_OK


# -------------------------------------------------------------------- build
def _common_options() -> argparse.ArgumentParser:
    """全局选项；同时挂到主命令和各子命令上，`scan --offline` 与 `--offline scan` 都认。"""
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--version", "-V", action="version",
                        version=f"{TOOL_NAME} v{TOOL_VERSION}",
                        help="打印版本后退出")
    common.add_argument("--install", help="DSH 安装目录（含 resources/app.asar 的那一级）")
    common.add_argument("--profile", help="profile 名称（默认 DSH_PROFILE 或 desktop）")
    common.add_argument("--json", help="把体检结果写入该 JSON 文件")
    common.add_argument("--verbose", "-v", action="store_true", help="输出完整判据")
    common.add_argument("--deep", action="store_true", help="深校验：启动 node 读取配置与模块解析")
    common.add_argument("--offline", action="store_true", help="不访问网络")
    common.add_argument("--handoff", action="store_true", help="结束后生成交接包")
    return common


def build_parser() -> argparse.ArgumentParser:
    common = _common_options()
    parser = argparse.ArgumentParser(
        prog="DSHDoctor",
        parents=[common],
        description=f"{TOOL_NAME} v{TOOL_VERSION} —— DeepSeek Harness 体检 / 修复 / 换新 / 交接",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="不带参数运行会打开图形界面。",
    )
    subs = parser.add_subparsers(dest="command")

    subs.add_parser("scan", parents=[common], help="体检").set_defaults(func=cmd_scan)

    fix = subs.add_parser("fix", parents=[common], help="修复异常")
    fix.add_argument("--all", action="store_true", help="纳入全部风险等级（含高）")
    fix.add_argument("--dry-run", action="store_true", help="只列出将要执行的动作，不改任何文件")
    fix.add_argument("--risk", default="low", choices=list(Risk.ORDER), help="纳入修复的最大风险等级")
    fix.add_argument("--action", help="只执行指定动作")
    fix.set_defaults(func=cmd_fix)

    update = subs.add_parser("update", parents=[common], help="检查/执行插件更新")
    update.add_argument("--apply", action="store_true", help="真正执行更新")
    update.add_argument("--also-builtin", action="store_true", help="把 @deepseek-ai 内置包也纳入查询")
    update.add_argument("--quiet", "-q", action="store_true", help="不打印错误细节")
    update.set_defaults(func=cmd_update)

    pack = subs.add_parser("handoff", parents=[common], help="生成给其他 agent 的错误交接包")
    pack.add_argument("--out", help="输出目录（默认 Data/reports）")
    pack.set_defaults(func=cmd_handoff)

    subs.add_parser("diff", parents=[common], help="与最近一次备份对比依赖变化").set_defaults(func=cmd_diff)
    subs.add_parser("env", parents=[common], help="打印解析到的环境信息（JSON）").set_defaults(func=cmd_env)
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if not argv:
        from .gui import main as gui_main
        return gui_main()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_USAGE
    try:
        return args.func(args) or 0
    except KeyboardInterrupt:
        print("\n已中断。")
        return EXIT_USAGE
    except Exception as exc:  # noqa: BLE001 - CLI 兜底
        print(f"执行失败: {type(exc).__name__}: {exc}")
        if getattr(args, "verbose", False):
            import traceback
            traceback.print_exc()
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
