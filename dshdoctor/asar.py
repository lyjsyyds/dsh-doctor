"""纯 Python 的 ASAR 读取器。

头部布局（实测 DSH 44.7.0）：
    0..4    uint32 = 4
    4..8    uint32 = pickle_size
    8..12   uint32 = inner
    12..16  uint32 = json_length
    JSON 从 16 开始，长度 = json_length
    数据偏移 = 8 + pickle_size
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any, Iterator


class AsarError(Exception):
    """ASAR 无法读取（头损坏、成员缺失等）。"""


class AsarArchive:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._header: dict[str, Any] = {}
        self.data_offset = 0
        self.json_length = 0
        self.reason: str | None = None
        self._load()

    def _load(self) -> None:
        try:
            size = self.path.stat().st_size
        except OSError as exc:
            raise AsarError(f"无法访问文件: {exc.strerror or exc}") from None
        if size < 32:
            raise AsarError(f"文件太小（{size} 字节），不可能是 ASAR")
        with self.path.open("rb") as fh:
            head = fh.read(16)
            if len(head) != 16:
                raise AsarError("读取头部失败")
            v0, pickle_size, _inner, json_length = struct.unpack("<IIII", head)
            if v0 != 4:
                raise AsarError(f"头部魔数异常（首字段 = {v0}，应为 4）")
            if not (0 < json_length <= 160 * 1024 * 1024):
                raise AsarError(f"头部声明的 JSON 长度不合理（{json_length}）")
            self.data_offset = 8 + pickle_size
            if self.data_offset > size:
                raise AsarError(f"数据偏移 {self.data_offset} 超出文件长度 {size}")
            self.json_length = json_length
            fh.seek(16)
            blob = fh.read(json_length)
        if len(blob) != json_length:
            raise AsarError("头部 JSON 被截断")
        try:
            header = json.loads(blob.decode("utf-8", "replace"))
        except json.JSONDecodeError as exc:
            raise AsarError(f"头部 JSON 解析失败: {exc.msg}") from None
        if not isinstance(header, dict) or "files" not in header:
            raise AsarError("头部 JSON 缺少 files 树")
        self._header = header

    # ------------------------------------------------------------------ 遍历

    def _node(self, rel: str) -> dict[str, Any] | None:
        rel = rel.replace("\\", "/").strip("/")
        node: Any = self._header
        if rel:
            for part in rel.split("/"):
                if not isinstance(node, dict):
                    return None
                files = node.get("files")
                if not isinstance(files, dict):
                    return None
                node = files.get(part)
                if node is None:
                    return None
        return node if isinstance(node, dict) else None

    def exists(self, rel: str) -> bool:
        return self._node(rel) is not None

    def is_dir(self, rel: str) -> bool:
        node = self._node(rel)
        return bool(node and isinstance(node.get("files"), dict))

    def listdir(self, rel: str = "") -> list[str]:
        node = self._node(rel)
        if not node or not isinstance(node.get("files"), dict):
            return []
        return sorted(node["files"].keys())

    def size_of(self, rel: str) -> int | None:
        node = self._node(rel)
        if not node or "files" in node:
            return None
        try:
            return int(node.get("size", 0))
        except (TypeError, ValueError):
            return None

    def walk(self, rel: str = "", depth: int = 2) -> Iterator[tuple[str, str]]:
        """产出 (相对路径, 'dir'|'file')，深度受控。"""
        queue: list[tuple[str, int]] = [(rel, 0)]
        while queue:
            current, level = queue.pop(0)
            for name in self.listdir(current):
                child = f"{current}/{name}" if current else name
                if self.is_dir(child):
                    yield child, "dir"
                    if level + 1 < depth:
                        queue.append((child, level + 1))
                else:
                    yield child, "file"

    def read(self, rel: str, limit: int | None = None) -> bytes:
        node = self._node(rel)
        if node is None:
            raise AsarError(f"成员不存在: {rel}")
        if "files" in node:
            raise AsarError(f"目标是目录: {rel}")
        offset = self.data_offset + int(node.get("offset", 0))
        size = int(node.get("size", 0))
        if limit is not None:
            size = min(size, limit)
        with self.path.open("rb") as fh:
            fh.seek(offset)
            data = fh.read(size)
        if len(data) != size:
            raise AsarError(f"成员被截断: {rel}")
        return data

    def read_json(self, rel: str) -> Any:
        return json.loads(self.read(rel).decode("utf-8", "replace"))

    # ---------------------------------------------------------------- 包装信息

    def package_version(self, name: str, prefix: str = "dsh/node_modules") -> str | None:
        try:
            data = self.read_json(f"{prefix}/{name}/package.json")
        except (AsarError, json.JSONDecodeError):
            return None
        return data.get("version") if isinstance(data, dict) else None

    def installed_packages(self, prefix: str = "dsh/node_modules") -> dict[str, str]:
        result: dict[str, str] = {}
        for entry in self.listdir(prefix):
            if entry.startswith("."):
                continue
            if entry.startswith("@"):
                for sub in self.listdir(f"{prefix}/{entry}"):
                    version = self.package_version(f"{entry}/{sub}", prefix)
                    if version:
                        result[f"{entry}/{sub}"] = version
            else:
                version = self.package_version(entry, prefix)
                if version:
                    result[entry] = version
        return result


def try_open(path: Path) -> tuple[AsarArchive | None, str | None]:
    try:
        return AsarArchive(path), None
    except AsarError as exc:
        return None, str(exc)
    except OSError as exc:
        return None, f"读取失败: {exc.strerror or exc}"
