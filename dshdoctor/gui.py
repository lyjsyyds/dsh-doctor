"""图形界面：tkinter，无第三方依赖，中文界面，所有耗时动作走后台线程。"""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import TOOL_NAME, TOOL_VERSION, checks, handoff, paths, repair, updates, util
from .findings import COLOR, LABEL, Risk, Severity

FONT = ("Microsoft YaHei UI", 9)
FONT_BOLD = ("Microsoft YaHei UI", 9, "bold")
FONT_TITLE = ("Microsoft YaHei UI", 13, "bold")
FONT_MONO = ("Consolas", 9)

RISK_TEXT = {Risk.LOW: "低", Risk.MEDIUM: "中", Risk.HIGH: "高"}


def _enable_dpi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{TOOL_NAME} v{TOOL_VERSION}")
        self.geometry("1180x760")
        self.minsize(980, 620)
        self._queue: queue.Queue = queue.Queue()
        self._busy = False
        self._ctx: checks.Context | None = None
        self._rows: dict[str, object] = {}

        self._init_style()
        self._build()
        self.after(80, self._pump)
        self.after(120, self.scan)

    # ------------------------------------------------------------------ 样式
    def _init_style(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        style.configure(".", font=FONT)
        style.configure("Treeview", rowheight=24, font=FONT)
        style.configure("Treeview.Heading", font=FONT_BOLD)
        style.configure("Title.TLabel", font=FONT_TITLE)
        style.configure("Hint.TLabel", foreground="#666666")
        style.configure("Ok.TLabel", foreground="#1e7d34", font=FONT_BOLD)
        style.configure("Bad.TLabel", foreground="#b03028", font=FONT_BOLD)
        style.configure("Warn.TLabel", foreground="#a5610c", font=FONT_BOLD)

    # ------------------------------------------------------------------ 布局
    def _build(self) -> None:
        header = ttk.Frame(self, padding=(12, 10, 12, 4))
        header.pack(fill="x")
        ttk.Label(header, text="DSH Doctor", style="Title.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(header, text=f"v{TOOL_VERSION}  ·  DeepSeek Harness 体检 / 修复 / 换新 / 交接",
                  style="Hint.TLabel").grid(row=0, column=1, sticky="w", padx=(10, 0))
        self.status_label = ttk.Label(header, text="准备中…", style="Hint.TLabel")
        self.status_label.grid(row=0, column=2, sticky="e")
        header.columnconfigure(1, weight=1)

        env = ttk.LabelFrame(self, text=" 环境 ", padding=(10, 6))
        env.pack(fill="x", padx=12, pady=(2, 6))
        self.env_text = tk.StringVar(value="正在检测…")
        ttk.Label(env, textvariable=self.env_text, justify="left", font=FONT).pack(fill="x")

        bar = ttk.Frame(self, padding=(12, 2))
        bar.pack(fill="x")
        self.btn_scan = ttk.Button(bar, text="重新体检", command=self.scan, width=11)
        self.btn_scan.pack(side="left")
        self.btn_fix = ttk.Button(bar, text="修复选中", command=self.fix_selected, width=11)
        self.btn_fix.pack(side="left", padx=(6, 0))
        self.btn_fix_all = ttk.Button(bar, text="一键修复", command=self.fix_all, width=11)
        self.btn_fix_all.pack(side="left", padx=(6, 0))
        self.btn_update = ttk.Button(bar, text="检查更新", command=self.check_updates, width=11)
        self.btn_update.pack(side="left", padx=(6, 0))
        self.btn_handoff = ttk.Button(bar, text="生成交接包", command=self.make_handoff, width=12)
        self.btn_handoff.pack(side="left", padx=(6, 0))

        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)
        self.var_deep = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="深校验", variable=self.var_deep).pack(side="left")
        self.var_offline = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="离线", variable=self.var_offline).pack(side="left", padx=(8, 0))
        ttk.Button(bar, text="设置…", command=self.open_settings, width=8).pack(side="right")
        ttk.Button(bar, text="打开数据目录", command=self.open_data_dir, width=13).pack(side="right", padx=(0, 6))

        body = ttk.PanedWindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=12, pady=6)

        left = ttk.Frame(body)
        body.add(left, weight=3)
        ttk.Label(left, text="体检结果（勾选后可针对性修复）").pack(anchor="w")
        holder = ttk.Frame(left)
        holder.pack(fill="both", expand=True, pady=(4, 0))
        columns = ("sev", "id", "title")
        self.tree = ttk.Treeview(holder, columns=columns, show="tree headings", selectmode="browse")
        self.tree.heading("#0", text="")
        self.tree.column("#0", width=28, stretch=False, anchor="center")
        self.tree.heading("sev", text="级别")
        self.tree.column("sev", width=64, stretch=False, anchor="center")
        self.tree.heading("id", text="编号")
        self.tree.column("id", width=60, stretch=False, anchor="center")
        self.tree.heading("title", text="问题")
        self.tree.column("title", width=380, anchor="w")
        self.tree.tag_configure(Severity.CRITICAL, foreground=COLOR[Severity.CRITICAL])
        self.tree.tag_configure(Severity.PROBLEM, foreground=COLOR[Severity.PROBLEM])
        self.tree.tag_configure(Severity.NOTICE, foreground=COLOR[Severity.NOTICE])
        self.tree.tag_configure(Severity.INFO, foreground=COLOR[Severity.INFO])
        self.tree.tag_configure("done", foreground="#8a8a8a")
        scroll = ttk.Scrollbar(holder, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<space>", lambda _e: self._toggle_current())
        self.tree.bind("<Double-1>", lambda _e: self._toggle_current())

        right = ttk.Frame(body)
        body.add(right, weight=2)
        ttk.Label(right, text="详情").pack(anchor="w")
        self.detail = tk.Text(right, wrap="word", font=FONT, height=14, relief="flat",
                              background="#fbfbfb", padx=10, pady=8, spacing1=2, spacing3=4)
        self.detail.pack(fill="both", expand=True, pady=(4, 0))
        self.detail.configure(state="disabled")
        self._detail_tags()

        log_frame = ttk.LabelFrame(self, text=" 日志 ", padding=(8, 4))
        log_frame.pack(fill="both", expand=False, padx=12, pady=(0, 10))
        self.log = tk.Text(log_frame, height=8, font=FONT_MONO, wrap="none", relief="flat",
                           background="#1f2329", foreground="#d6dae0", insertbackground="#d6dae0")
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=log_scroll.set)
        self.log.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")

        self.progress = ttk.Progressbar(self, mode="indeterminate")
        self.progress.pack(fill="x", padx=12, pady=(0, 6))

    def _detail_tags(self) -> None:
        self.detail.tag_configure("h1", font=("Microsoft YaHei UI", 11, "bold"), spacing1=6, spacing3=4)
        self.detail.tag_configure("key", font=FONT_BOLD)
        self.detail.tag_configure("mono", font=FONT_MONO, background="#f0f0f0")
        self.detail.tag_configure("muted", foreground="#666666")

    # ------------------------------------------------------------ 线程与日志
    def _pump(self) -> None:
        try:
            while True:
                job = self._queue.get_nowait()
                job()
        except queue.Empty:
            pass
        self.after(80, self._pump)

    def _post(self, fn) -> None:
        self._queue.put(fn)

    def _log(self, text: str) -> None:
        if threading.current_thread() is threading.main_thread():
            self._log_ui(text)
        else:
            self._post(lambda: self._log_ui(text))

    def _log_ui(self, text: str) -> None:
        self.log.insert("end", text.rstrip() + "\n")
        self.log.see("end")

    def _status(self, text: str, kind: str = "hint") -> None:
        style = {"ok": "Ok.TLabel", "bad": "Bad.TLabel", "warn": "Warn.TLabel"}.get(kind, "Hint.TLabel")
        self._post(lambda: self.status_label.configure(text=text, style=style))

    def _set_busy(self, busy: bool) -> None:
        def apply() -> None:
            self._busy = busy
            state = "disabled" if busy else "normal"
            for button in (self.btn_scan, self.btn_fix, self.btn_fix_all, self.btn_update, self.btn_handoff):
                button.configure(state=state)
            if busy:
                self.progress.configure(mode="indeterminate")
                self.progress.start(14)
            else:
                self.progress.stop()
                self.progress.configure(mode="determinate")
                self.progress["value"] = 0
        if threading.current_thread() is threading.main_thread():
            apply()
        else:
            self._post(apply)

    def _run(self, work, done=None, label: str = "") -> None:
        """后台执行 work()，结果交给 done(result) 在主线程处理。"""
        if self._busy:
            self._log("[提示] 上一个操作还在进行，等它结束。")
            return
        self._set_busy(True)
        if label:
            self._status(label, "hint")

        def runner() -> None:
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001 - 线程兜底
                self._log(f"[失败] {type(exc).__name__}: {exc}")
                self._set_busy(False)
                self._status("出错", "bad")
                if done:
                    self._post(lambda: done(None))
                return
            self._set_busy(False)
            if done:
                self._post(lambda: done(result))

        threading.Thread(target=runner, daemon=True).start()

    # ------------------------------------------------------------------ 体检
    def _layout(self) -> paths.Layout:
        install = self._install_override()
        return paths.Layout.discover(profile_name=None, install=install,
                                     force=bool(install))

    def _install_override(self) -> str | None:
        return getattr(self, "_install_path", None)

    def scan(self) -> None:
        if self._busy:
            return

        deep = self.var_deep.get()          # Tk 变量只能在主线程读
        offline = self.var_offline.get()
        override = self._install_override()

        def work():
            layout = paths.Layout.discover(force=bool(override), install=override)
            ctx = checks.inspect(layout, deep=deep, offline=offline, progress=self._log)
            return layout, ctx

        self._log("—" * 60)
        self._run(work, done=self._after_scan, label="正在体检…")

    def _after_scan(self, payload) -> None:
        if not payload:
            self._status("体检失败", "bad")
            return
        layout, ctx = payload
        self._ctx = ctx
        self._render_env(layout, ctx)
        self._render_findings(ctx)
        report = ctx.report
        worst = report.worst
        if worst == Severity.CRITICAL:
            self._status(f"{report.summary_line()}", "bad")
        elif worst == Severity.PROBLEM:
            self._status(f"{report.summary_line()}", "warn")
        elif worst == Severity.NOTICE:
            self._status(f"{report.summary_line()}", "warn")
        else:
            self._status("体检通过：未发现问题", "ok")
        self._log(f"[完成] {report.summary_line()}")
        for error in report.errors:
            self._log(f"[内部异常] {error}")

    def _render_env(self, layout: paths.Layout, ctx: checks.Context) -> None:
        install = layout.install
        profile = layout.profile
        pieces = [
            f"安装：{install.body or '(未找到)'}   版本 {install.version or '?'}（desktop {install.desktop_version or '?'}）",
            f"Profile：{profile.name if profile else '(未找到)'}   {profile.dir if profile else ''}",
            f"依赖 {len(ctx.deps)} / 启用 {len(ctx.bundles)} / 已装目录 {len(ctx.packages)}"
            + (f"   Web：127.0.0.1:{ctx.web_port}" if ctx.web_port else ""),
        ]
        if install.error:
            pieces.append(f"注意：{install.error}")
        self.env_text.set("\n".join(pieces))

    def _render_findings(self, ctx: checks.Context) -> None:
        self.tree.delete(*self.tree.get_children())
        self._rows.clear()
        report = ctx.report
        for finding in report.findings:
            fixable = finding.fix is not None and not finding.fixed
            mark = "☑" if fixable else ("·" if finding.fixed else " ")
            item = self.tree.insert(
                "", "end",
                text=mark,
                values=(LABEL.get(finding.severity, finding.severity), finding.id, finding.title),
                tags=(finding.severity,),
                open=False,
            )
            self._rows[item] = finding
        if not report.findings:
            self.tree.insert("", "end", text=" ", values=("", "", "没有发现问题"), tags=("done",))
        self._fill_detail(None)

    def _toggle_current(self) -> None:
        item = self._current_item()
        finding = self._rows.get(item)
        if not finding or finding.fix is None or finding.fixed:
            return
        current = self.tree.item(item, "text")
        self.tree.item(item, text="☑" if current != "☑" else "☐")

    def _current_item(self) -> str | None:
        item = self.tree.focus()
        if not item:
            selection = self.tree.selection()
            item = selection[0] if selection else ""
        return item or None

    def _check_all_fixable(self) -> None:
        for item, finding in self._rows.items():
            if finding.fix and not finding.fixed:
                self.tree.item(item, text="☑")

    def _on_select(self, _event=None) -> None:
        self._fill_detail(self._rows.get(self._current_item()))

    def _fill_detail(self, finding) -> None:
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if finding is None:
            self.detail.insert("end", "选中左侧任意一条查看判据、证据与建议动作。\n", "muted")
            self.detail.insert("end", "\n勾选框表示该项有脚本修复路径：点「修复选中」执行；\n"
                                      "没有勾选框的是需要人工判断的项，会写进交接包。\n", "muted")
            self.detail.configure(state="disabled")
            return
        self.detail.insert("end", f"{finding.id}  {finding.title}\n", "h1")
        self.detail.insert("end", f"级别：{LABEL.get(finding.severity, finding.severity)}    "
                                  f"分类：{finding.category or '-'}\n", "muted")
        self.detail.insert("end", "\n判据\n", "key")
        self.detail.insert("end", finding.detail + "\n")
        if finding.evidence:
            self.detail.insert("end", "\n证据\n", "key")
            self.detail.insert("end", util.trim(util.redact_line(finding.evidence), 4000) + "\n", "mono")
        if finding.fix:
            self.detail.insert("end", "\n建议动作\n", "key")
            self.detail.insert("end", f"{finding.fix.label}（动作 {finding.fix.action}，"
                                      f"风险 {RISK_TEXT.get(finding.fix.risk, finding.fix.risk)}）\n")
            if finding.fix.params:
                self.detail.insert("end", str(finding.fix.params) + "\n", "mono")
        if finding.manual:
            self.detail.insert("end", "\n人工处置\n", "key")
            self.detail.insert("end", finding.manual + "\n")
        if finding.refs:
            self.detail.insert("end", "\n相关文件\n", "key")
            for ref in finding.refs[:12]:
                self.detail.insert("end", f"{ref}\n", "mono")
        self.detail.configure(state="disabled")

    # ------------------------------------------------------------------ 修复
    def _selected_actions(self) -> dict[str, dict]:
        chosen: dict[str, dict] = {}
        for item, finding in self._rows.items():
            if self.tree.item(item, "text") != "☑":
                continue
            if not finding.fix or finding.fixed:
                continue
            chosen.setdefault(finding.fix.action, {}).update(finding.fix.params or {})
        return chosen

    def fix_selected(self) -> None:
        if not self._ctx:
            return
        actions = self._selected_actions()
        if not actions:
            messagebox.showinfo(TOOL_NAME, "还没有勾选任何可修复项。\n\n双击左侧条目可以勾选，或者点「一键修复」按低风险批量处理。")
            return
        self._run_fix(actions)

    def fix_all(self) -> None:
        if not self._ctx:
            return
        report = self._ctx.report
        actions: dict[str, dict] = {}
        high: list[str] = []
        for finding in report.unfixed:
            spec = finding.fix
            if not spec:
                continue
            actions.setdefault(spec.action, {}).update(spec.params or {})
            if spec.risk == Risk.HIGH:
                high.append(spec.label)
        if not actions:
            messagebox.showinfo(TOOL_NAME, "没有可自动修复的项。\n\n剩下的都需要人工判断，可以点「生成交接包」。")
            return
        self._run_fix(actions, high_risk=high)

    def _run_fix(self, actions: dict[str, dict], high_risk: list[str] | None = None) -> None:
        ctx = self._ctx
        if ctx is None:
            return
        lines = [f"  · {key}  {repair.describe(key)[0] if repair.describe(key) else ''}"
                 for key in actions]
        extra = ""
        if high_risk:
            extra = ("\n\n其中高风险动作（可能影响已装插件的可用性）：\n"
                     + "\n".join(f"  ! {name}" for name in high_risk))
        if not messagebox.askyesno(TOOL_NAME,
                                   "将执行以下修复动作：\n\n" + "\n".join(lines) + extra
                                   + "\n\n每个动作前都会把相关文件备份到数据目录的 backups/ 下。继续吗？"):
            return

        deep = self.var_deep.get()

        def work():
            self._log(f"[开始] 执行 {len(actions)} 个修复动作")
            outcomes = repair.execute_many(ctx, list(actions.items()), log=self._log)
            self._log("[完成] 准备复查")
            after = checks.inspect(ctx.layout, deep=deep, offline=True)
            return outcomes, after

        self._run(work, done=self._after_fix, label="正在修复…")

    def _after_fix(self, payload) -> None:
        if not payload:
            self._status("修复失败", "bad")
            return
        outcomes, after_ctx = payload
        ok = sum(1 for outcome in outcomes if outcome.ok)
        self._log(f"[结果] {ok}/{len(outcomes)} 个动作成功")
        for outcome in outcomes:
            if not outcome.ok:
                self._log(f"  ! {outcome.label}: {outcome.message}")
        self._ctx = after_ctx
        self._render_findings(after_ctx)
        self._render_env(after_ctx.layout, after_ctx)
        report = after_ctx.report
        if report.worst in (Severity.CRITICAL, Severity.PROBLEM):
            self._status(f"修复后仍有问题：{report.summary_line()}", "warn")
        else:
            self._status("修复完成，未发现严重问题", "ok")
        if report.unfixed:
            messagebox.showinfo(TOOL_NAME,
                                f"修复完成 {ok}/{len(outcomes)}。\n\n剩余 {len(report.unfixed)} 项"
                                "（需人工判断的部分可以点「生成交接包」，交给其他 agent 继续处理）。")

    # ------------------------------------------------------------------ 更新
    def check_updates(self) -> None:
        if not self._ctx:
            return
        ctx = self._ctx
        if self.var_offline.get():
            messagebox.showinfo(TOOL_NAME, "离线模式下不查询注册表。取消勾选「离线」再试。")
            return

        def work():
            self._log("[开始] 查询插件最新版本")
            return updates.collect(ctx, progress=self._log)

        self._run(work, done=self._after_updates, label="正在查询最新版本…")

    def _after_updates(self, rows) -> None:
        if rows is None:
            self._status("查询失败", "bad")
            return
        if not rows:
            messagebox.showinfo(TOOL_NAME, "没有可检查的插件。")
            return
        UpdatesWindow(self, rows, self._ctx)

    def apply_updates(self, rows) -> None:
        ctx = self._ctx
        if not ctx or not rows:
            return

        deep = self.var_deep.get()

        def work():
            outcomes = []
            for row in rows:
                self._log(f"[升级] {row.name} {row.current} → {row.latest}")
                outcome = updates.apply(ctx, row, log=self._log)
                outcomes.append(outcome)
            after = checks.inspect(ctx.layout, deep=deep, offline=True)
            return outcomes, after

        self._run(work, done=self._after_fix, label="正在升级插件…")

    # -------------------------------------------------------------- 交接包
    def make_handoff(self) -> None:
        if not self._ctx:
            return
        ctx = self._ctx

        def work():
            self._log("[开始] 生成交接包")
            return handoff.build(ctx, ctx.report, [])

        self._run(work, done=self._after_handoff, label="正在生成交接包…")

    def _after_handoff(self, package) -> None:
        if package is None:
            self._status("交接包生成失败", "bad")
            return
        target = package.zip_path or package.directory
        self._log(f"[完成] 交接包：{target}")
        self._status("交接包已生成", "ok")
        if messagebox.askyesno(TOOL_NAME,
                               f"交接包已生成（{len(package.files)} 个文件）。\n\n"
                               f"目录：{package.directory}\n"
                               + (f"压缩包：{package.zip_path}\n" if package.zip_path else "")
                               + "\n打开所在目录吗？"):
            self._open_path(target.parent if package.zip_path else package.directory)

    # ---------------------------------------------------------------- 杂项
    def open_data_dir(self) -> None:
        self._open_path(paths.data_dir())

    def _open_path(self, path: Path) -> None:
        try:
            if os.name == "nt":
                os.startfile(str(path))  # noqa: S606
            else:
                import subprocess

                subprocess.Popen(["xdg-open", str(path)])
        except OSError as exc:
            messagebox.showerror(TOOL_NAME, f"无法打开 {path}：{exc}")

    def open_settings(self) -> None:
        SettingsWindow(self)


class UpdatesWindow(tk.Toplevel):
    def __init__(self, master: App, rows, ctx: checks.Context) -> None:
        super().__init__(master)
        self.title("插件更新")
        self.geometry("820x480")
        self.transient(master)
        self.master_app = master
        self.rows = rows

        top = ttk.Frame(self, padding=(10, 8))
        top.pack(fill="x")
        upgradable = [row for row in rows if row.upgradable]
        ttk.Label(top, text=f"共 {len(rows)} 个插件，{len(upgradable)} 个可更新",
                  font=FONT_BOLD).pack(side="left")
        ttk.Button(top, text="关闭", command=self.destroy, width=8).pack(side="right")
        ttk.Button(top, text="升级选中", command=self._apply, width=10).pack(side="right", padx=(0, 6))
        ttk.Button(top, text="全选可更新", command=self._select_all, width=11).pack(side="right", padx=(0, 6))

        frame = ttk.Frame(self, padding=(10, 0, 10, 10))
        frame.pack(fill="both", expand=True)
        columns = ("name", "current", "latest", "status")
        self.tree = ttk.Treeview(frame, columns=columns, show="tree headings", selectmode="browse")
        self.tree.heading("#0", text="")
        self.tree.column("#0", width=30, stretch=False, anchor="center")
        self.tree.heading("name", text="插件")
        self.tree.column("name", width=320, anchor="w")
        self.tree.heading("current", text="当前")
        self.tree.column("current", width=100, anchor="center")
        self.tree.heading("latest", text="最新")
        self.tree.column("latest", width=100, anchor="center")
        self.tree.heading("status", text="状态")
        self.tree.column("status", width=180, anchor="w")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", lambda _e: self._toggle())
        self.tree.bind("<space>", lambda _e: self._toggle())

        self.items: dict[str, object] = {}
        for row in rows:
            if row.upgradable:
                status = "可更新"
            elif row.error:
                status = f"查询失败：{util.trim(row.error, 40)}"
            elif row.pinned:
                status = "本地/内置来源"
            else:
                status = "已最新"
            item = self.tree.insert("", "end", text="☐",
                                    values=(row.name, row.current or "?", row.latest or "-", status))
            self.items[item] = row

    def _toggle(self) -> None:
        item = self.tree.focus()
        row = self.items.get(item)
        if not row or not row.upgradable:
            return
        self.tree.item(item, text="☑" if self.tree.item(item, "text") != "☑" else "☐")

    def _select_all(self) -> None:
        for item, row in self.items.items():
            if row.upgradable:
                self.tree.item(item, text="☑")

    def _apply(self) -> None:
        chosen = [row for item, row in self.items.items()
                  if self.tree.item(item, "text") == "☑" and row.upgradable]
        if not chosen:
            messagebox.showinfo("插件更新", "没有勾选可更新的插件。")
            return
        names = "\n".join(f"  {row.name}  {row.current} → {row.latest}" for row in chosen)
        if not messagebox.askyesno("插件更新", f"将升级以下 {len(chosen)} 个插件：\n\n{names}\n\n"
                                              "升级前会备份 package.json 与锁文件，失败会回滚。继续吗？"):
            return
        self.destroy()
        self.master_app.apply_updates(chosen)


class SettingsWindow(tk.Toplevel):
    def __init__(self, master: App) -> None:
        super().__init__(master)
        self.title("设置")
        self.geometry("560x320")
        self.transient(master)
        self.master_app = master
        config = repair.load_config()

        frame = ttk.Frame(self, padding=14)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="安装目录", font=FONT_BOLD).grid(row=0, column=0, sticky="w")
        self.var_install = tk.StringVar(value=config.get("installPath", "") or
                                        (master._ctx.layout.install.body if master._ctx else ""))
        entry = ttk.Entry(frame, textvariable=self.var_install, width=52)
        entry.grid(row=1, column=0, sticky="we", pady=(2, 10))
        ttk.Button(frame, text="浏览…", command=self._browse, width=8).grid(row=1, column=1, padx=(6, 0))

        ttk.Label(frame, text="npm 注册表（留空＝pnpm 默认，国内可填腾讯云镜像）", font=FONT_BOLD).grid(
            row=2, column=0, sticky="w")
        self.var_registry = tk.StringVar(value=config.get("registry", ""))
        combo = ttk.Combobox(frame, textvariable=self.var_registry, width=52, values=(
            "",
            "https://registry.npmjs.org/",
            "https://mirrors.cloud.tencent.com/npm/",
            "https://registry.npmmirror.com/",
        ))
        combo.grid(row=3, column=0, columnspan=2, sticky="we", pady=(2, 10))

        ttk.Label(frame, text="数据目录（备份 / 日志 / 交接包）", font=FONT_BOLD).grid(row=4, column=0, sticky="w")
        ttk.Label(frame, text=str(paths.data_dir()), foreground="#666666").grid(row=5, column=0, columnspan=2, sticky="w")

        ttk.Label(frame, text="说明：修复动作会先备份到 backups/；交接包写到 reports/。",
                  foreground="#666666").grid(row=6, column=0, columnspan=2, sticky="w", pady=(10, 0))

        bottom = ttk.Frame(frame)
        bottom.grid(row=7, column=0, columnspan=2, sticky="e", pady=(14, 0))
        ttk.Button(bottom, text="取消", command=self.destroy, width=9).pack(side="right")
        ttk.Button(bottom, text="保存", command=self._save, width=9).pack(side="right", padx=(0, 6))
        frame.columnconfigure(0, weight=1)

    def _browse(self) -> None:
        chosen = filedialog.askdirectory(title="选择 DeepSeek Harness 安装根目录（含 resources/app.asar）")
        if chosen:
            self.var_install.set(chosen)

    def _save(self) -> None:
        config = repair.load_config()
        install = self.var_install.get().strip()
        registry = self.var_registry.get().strip()
        config["installPath"] = install
        config["registry"] = registry
        try:
            repair.save_config(config)
        except OSError as exc:
            messagebox.showerror("设置", f"写配置失败：{exc}")
            return
        self.master_app._install_path = install or None
        self.master_app._log(f"[设置] 安装目录={install or '(自动)'}  注册表={registry or '(默认)'}")
        self.destroy()
        self.master_app.scan()


def main() -> int:
    _enable_dpi()
    app = App()
    try:
        app.mainloop()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
