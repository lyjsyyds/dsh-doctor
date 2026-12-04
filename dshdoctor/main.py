"""程序入口：无参数进界面，带参数走命令行。

双击 exe / 开始菜单快捷方式打开的是界面；命令行里带子命令（scan / fix / update /
handoff / diff / env）走命令行，方便被其他 agent 直接调用。

打包成 --noconsole 后，Windows 进程默认没有控制台，stdout/stderr 是 None，
print 会直接抛错。所以命令行模式下先 AttachConsole 到父进程的控制台，再把
标准流重绑到 CONOUT$，这样双击不闪黑框、命令行里又能看到输出。
"""

from __future__ import annotations

import os
import sys
from typing import Sequence

GUI_ALIASES = ("gui", "--gui", "-g", "/gui")
CLI_ALIASES = ("cli",)

_console_ready = False


def hide_console_if_alone() -> None:
    """双击启动时控制台只有本进程，直接隐藏；从 cmd/bash 启动时不动它。"""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        hwnd = kernel32.GetConsoleWindow()
        if not hwnd:
            return
        buffer = (ctypes.c_uint * 16)()
        count = kernel32.GetConsoleProcessList(buffer, 16)
        if 0 < count <= 1:
            ctypes.windll.user32.ShowWindow(hwnd, 0)  # SW_HIDE
    except Exception:
        pass


def attach_console() -> bool:
    """把当前进程挂到父进程的控制台，并重建标准流。成功返回 True。"""
    global _console_ready
    if _console_ready:
        return True
    if os.name != "nt":
        _console_ready = sys.stdout is not None
        return _console_ready

    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        if not kernel32.GetConsoleWindow():
            if not kernel32.AttachConsole(-1):  # ATTACH_PARENT_PROCESS
                return False
        if sys.stdout is None or not _usable(sys.stdout):
            sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
        if sys.stderr is None or not _usable(sys.stderr):
            sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
        if sys.stdin is None or not _usable(sys.stdin, read=True):
            try:
                sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
            except OSError:
                pass
    except Exception:
        return False

    try:  # 让 print 立即出现在控制台，而不是等进程退出
        sys.stdout.reconfigure(line_buffering=True)  # type: ignore[attr-defined]
    except Exception:
        pass
    _console_ready = True
    return True


def _usable(stream, read: bool = False) -> bool:
    try:
        if read:
            stream.readable()
        else:
            stream.write("")
        return True
    except Exception:
        return False


def prefer_utf8_streams() -> None:
    """输出到管道/文件时统一用 UTF-8；真实控制台保持系统代码页（中文才不乱码）。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is None or stream.isatty():
                continue
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


class _Tee:
    """把标准输出同时写进日志文件，命令行输出在 Data/logs/ 留档。"""

    def __init__(self, primary, backup) -> None:
        self._primary = primary
        self._backup = backup

    def write(self, data: str) -> int:
        if self._primary is not None:
            try:
                self._primary.write(data)
            except Exception:
                pass
        try:
            self._backup.write(data)
        except Exception:
            pass
        return len(data)

    def flush(self) -> None:
        for stream in (self._primary, self._backup):
            try:
                if stream is not None:
                    stream.flush()
            except Exception:
                pass

    def __getattr__(self, name):
        if self._primary is None:
            raise AttributeError(name)
        return getattr(self._primary, name)


def _tee_to_log() -> None:
    try:
        from . import paths, util

        log_path = paths.logs_dir() / f"cli-{util.stamp()}.log"
        handle = open(log_path, "a", encoding="utf-8", errors="replace")
    except Exception:
        return
    sys.stdout = _Tee(sys.stdout, handle)  # type: ignore[assignment]
    sys.stderr = _Tee(sys.stderr, handle)  # type: ignore[assignment]
    util.LAST_CLI_LOG = str(log_path)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    hide_console_if_alone()

    if not args or args[0].lower() in GUI_ALIASES:
        from .gui import main as gui_main

        return gui_main()

    if args[0].lower() in CLI_ALIASES:
        args = args[1:]

    attach_console()
    prefer_utf8_streams()
    _tee_to_log()

    from .cli import main as cli_main

    try:
        return cli_main(args)
    except KeyboardInterrupt:
        return 130
    finally:
        for stream in (sys.stdout, sys.stderr):
            try:
                if stream is not None:
                    stream.flush()
            except Exception:
                pass

        # 挂上的是别人的控制台，立刻退出会把提示吞掉；给 cmd 一点时间回显
        if _console_ready:
            try:
                sys.stdout.write("")
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
