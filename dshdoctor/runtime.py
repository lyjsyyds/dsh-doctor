"""运行时探测：进程枚举、端口监听、环境信息。"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass


@dataclass
class ProcEntry:
    pid: int
    image: str


def list_processes() -> list[ProcEntry]:
    """不依赖 tasklist 的进程枚举（psapi），失败返回空列表。"""
    if os.name != "nt":
        return []
    try:
        import ctypes
        from ctypes import wintypes

        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        buffer = (wintypes.DWORD * 8192)()
        needed = wintypes.DWORD()
        if not psapi.EnumProcesses(buffer, ctypes.sizeof(buffer), ctypes.byref(needed)):
            return []
        count = needed.value // ctypes.sizeof(wintypes.DWORD)
        entries: list[ProcEntry] = []
        for index in range(count):
            pid = int(buffer[index])
            if pid <= 4:
                continue
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                continue
            try:
                buf = ctypes.create_unicode_buffer(2048)
                size = wintypes.DWORD(2048)
                if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                    entries.append(ProcEntry(pid, buf.value))
            finally:
                kernel32.CloseHandle(handle)
        return entries
    except Exception:
        return []


def listening_ports() -> list[tuple[int, str, int]]:
    """返回 [(port, local_addr, pid)]，只取 LISTENING 状态。"""
    if os.name != "nt":
        return []
    import subprocess

    from .util import CREATE_NO_WINDOW
    try:
        out = subprocess.run(
            ["netstat", "-ano", "-p", "TCP"],
            capture_output=True,
            timeout=45,
            creationflags=CREATE_NO_WINDOW,
        ).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return []
    rows: list[tuple[int, str, int]] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP" or parts[3].upper() != "LISTENING":
            continue
        addr = parts[1]
        pid_text = parts[4]
        port_text = addr.rsplit(":", 1)[-1]
        try:
            rows.append((int(port_text), addr.rsplit(":", 1)[0], int(pid_text)))
        except ValueError:
            continue
    return rows


def find_dsh_processes(keyword: str = "deepseek harness") -> list[ProcEntry]:
    lowered = keyword.lower()
    return [p for p in list_processes() if lowered in os.path.basename(p.image).lower()]


def ports_of(pids: set[int]) -> list[tuple[int, str]]:
    result = []
    for port, addr, pid in listening_ports():
        if pid in pids:
            result.append((port, addr))
    return sorted(set(result))


def web_url_port() -> int | None:
    url = os.environ.get("DSH_WEB_URL", "").strip()
    if not url:
        return None
    match = re.search(r":(\d{2,5})(?:/|$)", url)
    return int(match.group(1)) if match else None


def platform_tag() -> str:
    return f"{sys.platform}-{os.environ.get('PROCESSOR_ARCHITECTURE', '?')}"
