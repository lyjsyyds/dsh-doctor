"""通用工具：JSON 读写、子进程、备份、脱敏、版本比较。"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

CREATE_NO_WINDOW = 0x08000000
Progress = Callable[[str], None]


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def human_size(n: float | int | None) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# --------------------------------------------------------------------------- JSON


class JsonError(Exception):
    pass


def read_text(path: Path, limit: int | None = None) -> str:
    data = path.read_bytes()
    if limit is not None:
        data = data[:limit]
    return data.decode("utf-8-sig", "replace")


def read_json(path: Path) -> Any:
    try:
        return json.loads(read_text(path))
    except FileNotFoundError:
        raise JsonError("文件不存在") from None
    except json.JSONDecodeError as exc:
        raise JsonError(f"JSON 语法错误（第 {exc.lineno} 行第 {exc.colno} 列）: {exc.msg}") from None
    except OSError as exc:
        raise JsonError(f"读取失败: {exc.strerror or exc}") from None


def dump_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2)


def write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".dshdoctor-tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def write_json_atomic(path: Path, obj: Any) -> None:
    write_text_atomic(path, dump_json(obj) + "\n")


# ------------------------------------------------------------------------- 备份


def backup_file(path: Path, backup_root: Path, label: str = "") -> Path | None:
    """把文件复制进备份目录，返回备份路径；源不存在返回 None。"""
    if not path.exists():
        return None
    target_dir = backup_root / (label or "files")
    target_dir.mkdir(parents=True, exist_ok=True)
    dest = target_dir / path.name
    if dest.exists():
        dest = target_dir / f"{path.name}.{stamp()}"
    shutil.copy2(path, dest)
    return dest


def copy_tree_into(src: Path, dest_dir: Path) -> Path | None:
    if not src.exists():
        return None
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / src.name
    if dest.exists():
        dest = dest_dir / f"{src.name}.{stamp()}"
    if src.is_dir():
        shutil.copytree(src, dest, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    else:
        shutil.copy2(src, dest)
    return dest


# ----------------------------------------------------------------------- 子进程


@dataclass
class RunResult:
    rc: int
    out: str
    err: str
    seconds: float
    timed_out: bool = False

    @property
    def combined(self) -> str:
        return (self.out + ("\n" if self.out and self.err else "") + self.err).strip()

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out


def _startupinfo():
    if os.name != "nt":
        return None
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    return si


def run(
    args: Sequence[str | os.PathLike[str]],
    cwd: Path | None = None,
    timeout: float = 180,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
) -> RunResult:
    cmd = [str(a) for a in args]
    full_env = dict(os.environ)
    full_env.update({"NO_COLOR": "1", "PYTHONIOENCODING": "utf-8", "npm_config_color": "false"})
    if env:
        full_env.update(env)
    started = time.time()
    kwargs: dict[str, Any] = dict(
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        cwd=str(cwd) if cwd else None,
        env=full_env,
    )
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
        si = _startupinfo()
        if si:
            kwargs["startupinfo"] = si
    try:
        proc = subprocess.Popen(cmd, **kwargs)  # type: ignore[arg-type]
    except FileNotFoundError:
        return RunResult(127, "", f"找不到可执行文件: {cmd[0]}", time.time() - started)
    except OSError as exc:
        return RunResult(126, "", f"启动失败: {exc}", time.time() - started)

    timed_out = False
    try:
        out, err = proc.communicate(input_text.encode("utf-8") if input_text is not None else None, timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(proc)
        try:
            out, err = proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            out, err = b"", b""
    return RunResult(
        proc.returncode if proc.returncode is not None else -1,
        (out or b"").decode("utf-8", "replace"),
        (err or b"").decode("utf-8", "replace"),
        time.time() - started,
        timed_out,
    )


def _kill_tree(proc: subprocess.Popen) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=20,
                creationflags=CREATE_NO_WINDOW,
            )
            return
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass


# ------------------------------------------------------------------------- 脱敏

_SECRET_PATTERNS = [
    re.compile(r"(?i)\b(api[_-]?key|apikey|access[_-]?key|secret[_-]?key|secret|token|password|passwd|pwd|"
               r"authorization|bearer|auth|cookie|session[_-]?id|private[_-]?key)\b(\s*[:=]\s*)(\"[^\"]{4,}\"|'[^']{4,}'|[^\s,;\"']{6,})"),
    re.compile(r"\b(sk-[A-Za-z0-9_\-]{12,})"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{12,})"),
    re.compile(r"\b(xox[abprs]-[A-Za-z0-9\-]{10,})"),
    re.compile(r"\b(AKIA[0-9A-Z]{12,}|LTAI[0-9A-Za-z]{12,})\b"),
    re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,})"),
]

MASK = "***REDACTED***"


def redact_line(line: str) -> str:
    out = line
    for pat in _SECRET_PATTERNS:
        def _sub(m: re.Match) -> str:
            if m.lastindex and m.lastindex >= 3:
                return f"{m.group(1)}{m.group(2)}{MASK}"
            return MASK
        out = pat.sub(_sub, out)
    return out


def redact_text(text: str) -> str:
    return "\n".join(redact_line(line) for line in text.splitlines())


# ------------------------------------------------------------------------ 压缩


def zip_dir(src_dir: Path, zip_path: Path) -> Path:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(src_dir.rglob("*")):
            if item.is_file():
                zf.write(item, item.relative_to(src_dir).as_posix())
    return zip_path


# ------------------------------------------------------------------------ 其它


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def is_writable_dir(path: Path) -> bool:
    try:
        if not path.is_dir():
            return False
        probe = path / ".dshdoctor-write-probe"
        probe.write_text("x", encoding="utf-8")
        probe.unlink()
        return True
    except OSError:
        return False


def free_space_gb(path: Path) -> float | None:
    try:
        anchor = path
        while not anchor.exists() and anchor != anchor.parent:
            anchor = anchor.parent
        usage = shutil.disk_usage(anchor)
        return usage.free / (1024 ** 3)
    except OSError:
        return None


def tail_lines(path: Path, count: int = 60) -> list[str]:
    try:
        text = read_text(path)
    except OSError:
        return []
    return text.splitlines()[-count:]


def iter_ndjson_tail(path: Path, count: int = 400) -> list[dict]:
    rows: list[dict] = []
    for line in tail_lines(path, count):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


# -------------------------------------------------------------------- 版本比较


_VER_RE = re.compile(r"^v?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.\-]+))?(?:\+[0-9A-Za-z.\-]+)?$")


def parse_version(value: str) -> tuple[tuple[int, ...], tuple[str, ...]] | None:
    m = _VER_RE.match((value or "").strip())
    if not m:
        return None
    nums = tuple(int(p) for p in m.group(1).split("."))
    pre = tuple(p for p in (m.group(2) or "").split(".") if p)
    return nums, pre


def compare_version(a: str, b: str) -> int:
    pa, pb = parse_version(a), parse_version(b)
    if not pa or not pb:
        return 0 if (a or "") == (b or "") else (-1 if (a or "") < (b or "") else 1)
    na, prea = pa
    nb, preb = pb
    width = max(len(na), len(nb))
    na += (0,) * (width - len(na))
    nb += (0,) * (width - len(nb))
    if na != nb:
        return -1 if na < nb else 1
    if not prea and not preb:
        return 0
    if not prea:
        return 1
    if not preb:
        return -1
    for x, y in zip(prea, preb):
        if x == y:
            continue
        xn, yn = x.isdigit(), y.isdigit()
        if xn and yn:
            return -1 if int(x) < int(y) else 1
        if xn != yn:
            return -1 if xn else 1
        return -1 if x < y else 1
    return 0 if len(prea) == len(preb) else (-1 if len(prea) < len(preb) else 1)


def is_newer(candidate: str, current: str) -> bool:
    return compare_version(candidate, current) > 0


def trim(text: str, width: int = 220) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= width else text[: width - 1] + "…"
