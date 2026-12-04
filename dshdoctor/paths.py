"""安装 / Profile / 运行时的位置发现。

发现顺序：环境变量 → 注册表卸载项 → 常见安装根目录扫描。
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from . import util
from .asar import AsarArchive, try_open

EXE_NAMES = ("DeepSeek Harness.exe", "DeepSeekHarness.exe")
ASAR_REL = ("resources", "app.asar")


# --------------------------------------------------------------------- 工具自身


def tool_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def data_dir() -> Path:
    """按 windows-app-layout：<应用>/Body/<exe> 与 <应用>/Data/<数据> 同级。"""
    override = os.environ.get("DSHDOCTOR_HOME")
    if override:
        return Path(override).expanduser().resolve()
    root = tool_root()
    if root.name.lower() == "body":
        return root.parent / "Data"
    if (root / "Body").is_dir():
        return root / "Data"
    return root / ".dshdoctor"


def subdir(name: str) -> Path:
    path = data_dir() / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def backups_dir() -> Path:
    return subdir("backups")


def reports_dir() -> Path:
    return subdir("reports")


def logs_dir() -> Path:
    return subdir("logs")


def newest_backup_package_json() -> Path | None:
    """最近一次备份里保存的 profile package.json（用于 diff 对比）。"""
    root = backups_dir()
    try:
        candidates = sorted(root.glob("*/files/package.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        return None
    return candidates[0] if candidates else None


# ------------------------------------------------------------------------ 安装


@dataclass
class InstallInfo:
    body: Path | None = None
    exe: Path | None = None
    asar: Path | None = None
    runtime_dir: Path | None = None
    version: str = ""
    desktop_version: str = ""
    runtime_node: str = ""
    runtime_pnpm: str = ""
    declared_node: str = ""
    declared_pnpm: str = ""
    node_exe: Path | None = None
    pnpm_cjs: Path | None = None
    source: str = "none"
    error: str = ""

    @property
    def found(self) -> bool:
        return bool(self.body and self.asar)

    def cli_js(self) -> str:
        """asar 内 CLI 入口（供 ELECTRON_RUN_AS_NODE 使用）。"""
        return "dsh/node_modules/@deepseek-ai/dsh-desktop-host/lib/cli.js"

    def cli_command(self) -> list[str] | None:
        if not (self.exe and self.asar):
            return None
        target = f"{self.asar}/{self.cli_js()}".replace("\\", "/")
        return [str(self.exe), "--expose-internals", target]

    def to_dict(self) -> dict:
        return {
            "body": str(self.body) if self.body else None,
            "exe": str(self.exe) if self.exe else None,
            "asar": str(self.asar) if self.asar else None,
            "version": self.version,
            "desktopVersion": self.desktop_version,
            "runtime": {"node": self.runtime_node, "pnpm": self.runtime_pnpm},
            "declared": {"node": self.declared_node, "pnpm": self.declared_pnpm},
            "nodeExe": str(self.node_exe) if self.node_exe else None,
            "pnpmCjs": str(self.pnpm_cjs) if self.pnpm_cjs else None,
            "source": self.source,
        }


def _climb_to_body(start: Path) -> Path | None:
    """从任意子目录向上找到含 resources/app.asar 的安装根。"""
    current = start
    for _ in range(16):
        if current is None:
            break
        if (current / ASAR_REL[0] / ASAR_REL[1]).is_file():
            return current
        if current.parent == current:
            break
        current = current.parent
    return None


def _from_directory(path: Path) -> InstallInfo | None:
    body = _climb_to_body(path)
    if body is None and (path / "Body" / ASAR_REL[0] / ASAR_REL[1]).is_file():
        body = path / "Body"
    if body is None:
        return None
    return _populate(body, "scan")


def _registry_bodies() -> list[Path]:
    if os.name != "nt":
        return []
    try:
        import winreg
    except ImportError:
        return []
    roots = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    found: list[Path] = []
    for hive, sub in roots:
        try:
            with winreg.OpenKey(hive, sub) as key:
                for index in range(0, 4096):
                    try:
                        child_name = winreg.EnumKey(key, index)
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(key, child_name) as child:
                            def _get(name: str) -> str:
                                try:
                                    return str(winreg.QueryValueEx(child, name)[0])
                                except OSError:
                                    return ""
                            label = _get("DisplayName")
                            if "deepseek" not in label.lower() or "harness" not in label.lower():
                                continue
                            location = _get("InstallLocation") or _get("DisplayIcon")
                            if not location:
                                continue
                            candidate = Path(location.strip('"').split(",")[0])
                            if candidate.suffix.lower() == ".exe":
                                candidate = candidate.parent
                            for probe in (candidate, candidate / "Body"):
                                if (probe / ASAR_REL[0] / ASAR_REL[1]).is_file():
                                    found.append(probe)
                    except OSError:
                        continue
        except OSError:
            continue
    return found


def _scan_roots() -> list[Path]:
    roots: list[Path] = []
    env = os.environ
    local = env.get("LOCALAPPDATA")
    for candidate in (
        Path("D:/APP"),
        Path("C:/APP"),
        Path("E:/APP"),
        Path(local) / "Programs" if local else None,
        Path("C:/Program Files"),
        Path("C:/Program Files (x86)"),
    ):
        if candidate and candidate.is_dir():
            roots.append(candidate)
    bodies: list[Path] = []
    for root in roots:
        try:
            children = list(root.iterdir())
        except OSError:
            continue
        for child in children[:400]:
            if not child.is_dir():
                continue
            for probe in (child / "Body", child):
                if (probe / ASAR_REL[0] / ASAR_REL[1]).is_file():
                    bodies.append(probe)
                    break
    return bodies


def _read_version_file(body: Path) -> str:
    try:
        return util.read_text(body / "version").strip()
    except OSError:
        return ""


def _populate(body: Path, source: str) -> InstallInfo:
    info = InstallInfo(body=body, source=source)
    info.asar = body / ASAR_REL[0] / ASAR_REL[1]
    for name in EXE_NAMES:
        candidate = body / name
        if candidate.is_file():
            info.exe = candidate
            break
    if info.exe is None:
        try:
            exes = sorted((p for p in body.glob("*.exe") if p.is_file()), key=lambda p: p.stat().st_size, reverse=True)
            if exes:
                info.exe = exes[0]
        except OSError:
            pass
    info.version = _read_version_file(body)
    runtime = body / "resources" / "runtime"
    if runtime.is_dir():
        info.runtime_dir = runtime
        try:
            versions = util.read_json(runtime / "versions.json")
            if isinstance(versions, dict):
                info.declared_node = str(versions.get("node", ""))
                info.declared_pnpm = str(versions.get("pnpm", ""))
        except util.JsonError:
            pass
        primary = runtime / "primary-runtime"
        try:
            manifest = util.read_json(primary / "runtime.json")
            if isinstance(manifest, dict):
                info.desktop_version = str(manifest.get("desktopVersion", ""))
                info.runtime_node = str(manifest.get("node", ""))
                info.runtime_pnpm = str(manifest.get("pnpm", ""))
        except util.JsonError:
            pass
        deps = primary / "dependencies"
        node_exe = deps / "node" / "bin" / "node.exe"
        pnpm_cjs = deps / "pnpm" / "bin" / "pnpm.cjs"
        if not node_exe.is_file():
            for candidate in runtime.glob("*/dependencies/node/bin/node.exe"):
                node_exe = candidate
                break
        if not pnpm_cjs.is_file():
            for candidate in runtime.glob("*/dependencies/pnpm/bin/pnpm.cjs"):
                pnpm_cjs = candidate
                break
        info.node_exe = node_exe if node_exe.is_file() else None
        info.pnpm_cjs = pnpm_cjs if pnpm_cjs.is_file() else None
    return info


_CACHE: dict[str, object] = {}


def find_install(force: bool = False, explicit: str | Path | None = None) -> InstallInfo:
    if explicit:
        target = Path(explicit).expanduser()
        if not target.exists():
            return InstallInfo(source="explicit", error=f"路径不存在：{target}")
        body = _climb_to_body(target)
        if body is None:
            nested = _from_directory(target)
            if nested is not None and nested.found:
                nested.source = "explicit"
                return nested
            return InstallInfo(source="explicit", error=f"{target} 下没有 resources/app.asar")
        info = _populate(body, "explicit")
        if not info.found:
            info.error = f"{body} 里缺少 resources/app.asar"
        return info

    if not force and "install" in _CACHE:
        return _CACHE["install"]  # type: ignore[return-value]

    env_dir = os.environ.get("DSH_INSTALL_DIR", "").strip()
    if env_dir:
        candidate = Path(env_dir)
        if candidate.exists():
            body = _climb_to_body(candidate)
            if body:
                info = _populate(body, "env")
                _CACHE["install"] = info
                return info

    for body in _registry_bodies():
        info = _populate(body, "registry")
        if info.found:
            _CACHE["install"] = info
            return info

    bodies = _scan_roots()
    # 有多个安装时优先取版本文件最新、asar 最大的
    best: InstallInfo | None = None
    for body in bodies:
        info = _populate(body, "scan")
        if not info.found:
            continue
        if best is None:
            best = info
            continue
        if (util.compare_version(info.version, best.version) > 0) or (
            info.version == best.version and (info.asar.stat().st_size if info.asar else 0) > (best.asar.stat().st_size if best.asar else 0)
        ):
            best = info
    _CACHE["install"] = best or InstallInfo()
    return _CACHE["install"]  # type: ignore[return-value]


# ----------------------------------------------------------------------- Profile


@dataclass
class ProfileInfo:
    home: Path
    name: str
    dir: Path
    exists: bool = False

    @property
    def package_json(self) -> Path:
        return self.dir / "package.json"

    @property
    def node_modules(self) -> Path:
        return self.dir / "node_modules"

    @property
    def patch_file(self) -> Path:
        return self.dir / "cordis.patch.yml"

    @property
    def lock_file(self) -> Path:
        return self.dir / "pnpm-lock.yaml"

    @property
    def workspace_file(self) -> Path:
        return self.dir / "pnpm-workspace.yaml"

    @property
    def market_dir(self) -> Path:
        return self.dir / ".dsh-market"

    def to_dict(self) -> dict:
        return {"home": str(self.home), "name": self.name, "dir": str(self.dir), "exists": self.exists}


def dsh_home() -> Path:
    env = os.environ.get("DSH_HOME", "").strip()
    if env:
        return Path(env)
    return Path.home() / ".dsh"


def list_profiles(home: Path | None = None) -> list[str]:
    base = (home or dsh_home()) / "profiles"
    if not base.is_dir():
        return []
    names: list[str] = []
    try:
        for child in base.iterdir():
            if child.is_dir() and not child.name.startswith("."):
                names.append(child.name)
    except OSError:
        return []
    return sorted(names)


def profile_info(name: str | None = None, home: Path | None = None) -> ProfileInfo:
    base_home = Path(os.environ.get("DSH_HOME", "")).expanduser() if os.environ.get("DSH_HOME") else (home or dsh_home())
    if home is not None and not os.environ.get("DSH_HOME"):
        base_home = home
    info_name = name or os.environ.get("DSH_PROFILE") or "desktop"
    env_dir = os.environ.get("DSH_PROFILE_DIR", "").strip()
    if env_dir and (name is None or name == os.environ.get("DSH_PROFILE")):
        directory = Path(env_dir)
    else:
        directory = base_home / "profiles" / info_name
    return ProfileInfo(home=base_home, name=info_name, dir=directory, exists=directory.is_dir())


# ------------------------------------------------------------------------ Layout


@dataclass
class Layout:
    install: InstallInfo
    profile: ProfileInfo
    asar: AsarArchive | None = None
    asar_error: str | None = None

    @classmethod
    def discover(cls, profile_name: str | None = None, home: Path | None = None, force: bool = False,
                 install: str | Path | None = None) -> "Layout":
        info = find_install(force=force, explicit=install)
        profile = profile_info(profile_name, home)
        layout = cls(install=info, profile=profile)
        if info.asar and info.asar.is_file():
            archive, error = try_open(info.asar)
            layout.asar = archive
            layout.asar_error = error
        return layout

    @property
    def local_plugins(self) -> Path:
        return self.profile.home / "local-plugins"

    def node(self) -> Path | None:
        return self.install.node_exe

    def pnpm_cmd(self) -> list[str] | None:
        if self.install.node_exe and self.install.pnpm_cjs:
            return [str(self.install.node_exe), str(self.install.pnpm_cjs)]
        return None

    def describe(self) -> str:
        parts = [
            f"安装: {self.install.body or '未发现'}",
            f"版本: {self.install.version or '?'}（desktop {self.install.desktop_version or '?'}）",
            f"Profile: {self.profile.dir}",
        ]
        return " | ".join(parts)
