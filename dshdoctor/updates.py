"""换新：查询注册表最新版本、批量比对、按需升级或切换版本。"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Iterable

from . import paths, repair, util
from .checks import Context

USER_AGENT = "DSHDoctor/1.0 (+local diagnostic)"
DEFAULT_REGISTRIES = (
    "",
    "https://registry.npmjs.org",
    "https://mirrors.cloud.tencent.com/npm",
)
MAX_WORKERS = 8


@dataclass
class UpdateRow:
    name: str
    current: str
    latest: str = ""
    spec: str = ""
    source: str = "profile"
    registry: str = ""
    error: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def upgradable(self) -> bool:
        return bool(self.latest) and not self.error and util.is_newer(self.latest, self.current)

    @property
    def pinned(self) -> bool:
        return self.spec.startswith(("link:", "file:")) or self.name.startswith("@deepseek-ai/")

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "current": self.current,
            "latest": self.latest,
            "spec": self.spec,
            "source": self.source,
            "registry": self.registry,
            "error": self.error,
            "upgradable": self.upgradable,
            "pinned": self.pinned,
        }


def _registries() -> list[str]:
    config = repair.load_config()
    configured = str(config.get("registry") or "").strip()
    order = [configured] if configured else []
    order.extend(DEFAULT_REGISTRIES)
    seen: set[str] = set()
    result: list[str] = []
    for item in order:
        key = item.rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def _fetch_json(url: str, timeout: float = 25) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    try:
        context = ssl.create_default_context()
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return json.loads(response.read().decode("utf-8", "replace"))
    except ssl.SSLError:
        # 本机证书链不完整时的兜底：只用于读取公开版本元数据
        context = ssl._create_unverified_context()  # noqa: SLF001
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return json.loads(response.read().decode("utf-8", "replace"))


def latest_version(name: str, timeout: float = 25) -> tuple[str, str, str]:
    """返回 (version, registry, error)。三个注册表按顺序试。"""
    encoded = urllib.parse.quote(name, safe="")
    last_error = ""
    for registry in _registries():
        base = (registry or "https://registry.npmjs.org").rstrip("/")
        url = f"{base}/{encoded}/latest"
        try:
            data = _fetch_json(url, timeout=timeout)
            version = str(data.get("version") or "")
            if version:
                return version, base, ""
            last_error = f"{base} 返回内容里没有 version"
        except urllib.error.HTTPError as exc:
            last_error = f"{base} HTTP {exc.code}"
            if exc.code == 404:
                return "", base, f"{name} 不在该注册表（404）"
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last_error = f"{base} 连接失败：{exc}"
    return "", "", last_error or "所有注册表都不可用"


def collect(ctx: Context, progress: Callable[[str], None] | None = None,
            include_builtin: bool = False) -> list[UpdateRow]:
    rows: list[UpdateRow] = []
    for name, spec in sorted(ctx.deps.items()):
        entry = ctx.packages.get(name)
        current = ""
        if entry and isinstance(entry.get("data"), dict):
            current = str(entry["data"].get("version") or "")
        elif spec.startswith(("link:", "file:")):
            current = "本地来源"
        rows.append(UpdateRow(name=name, current=current, spec=spec))
    for name in ctx.bundles:
        if name in ctx.deps:
            continue
        where, path = ctx.resolve(name)
        if where is None:
            continue
        if name.startswith("@deepseek-ai/") and not include_builtin:
            continue
        current = ""
        if path is not None:
            entry = ctx.packages.get(name)
            if entry and isinstance(entry.get("data"), dict):
                current = str(entry["data"].get("version") or "")
        elif ctx.layout.asar:
            current = ctx.layout.asar.package_version(name) or ""
        rows.append(UpdateRow(name=name, current=current, spec="", source=where))

    def work(row: UpdateRow) -> UpdateRow:
        if row.pinned:
            row.notes.append("本地/内置来源，不走注册表")
            return row
        if progress:
            progress(f"查询 {row.name}")
        version, registry, error = latest_version(row.name)
        row.latest, row.registry, row.error = version, registry, error
        return row

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        rows = list(pool.map(work, rows))
    rows.sort(key=lambda r: (not r.upgradable, r.name.lower()))
    return rows


def apply(ctx: Context, row: UpdateRow, version: str = "", log: Callable[[str], None] | None = None
          ) -> repair.RepairOutcome:
    target = version or row.latest
    if not target:
        return repair.RepairOutcome("upgrade_package", "升级插件", False, f"{row.name} 没有可用版本")
    return repair.execute(ctx, "upgrade_package", {"name": row.name, "version": target}, log)
