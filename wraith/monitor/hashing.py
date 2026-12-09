"""SHA-256 fingerprints of configured paths. Read only.

A directory becomes one fingerprint per regular file. Symlinks are recorded
as the link target's hash and are not followed. Files larger than 32 MiB are
recorded by size and mtime so a check cannot read an unbounded file into
the process.
"""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from pathlib import Path

from wraith.monitor.snapshot import Snapshot
from wraith.portable import portable_root

MAX_HASH_BYTES = 32 * 1024 * 1024
MAX_FILES = 2000
_CHUNK = 1024 * 1024


def app_code_dir() -> Path:
    """The installed ``wraith`` package directory."""
    return Path(__file__).resolve().parents[1]


def hosts_file() -> Path:
    if sys.platform == "win32":
        root = os.environ.get("SYSTEMROOT", "").strip() or r"C:\Windows"
        return Path(root) / "System32" / "drivers" / "etc" / "hosts"
    return Path("/etc/hosts")


def user_startup_folder() -> Path | None:
    """The per-user Startup folder on Windows. Other systems have no equivalent here."""
    if sys.platform != "win32":
        return None
    appdata = os.environ.get("APPDATA", "").strip()
    if not appdata:
        return None
    return (
        Path(appdata)
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
        / "Startup"
    )


def default_watch_paths() -> list[Path]:
    """Startup folder (Windows), the hosts file, and this package's code."""
    paths: list[Path] = []
    startup = user_startup_folder()
    if startup is not None:
        paths.append(startup)
    paths.append(hosts_file())
    paths.append(app_code_dir())
    return paths


def resolve_configured_path(text: str, *, home: Path) -> Path:
    """Resolve a config path. Relative paths follow the portable folder when present."""
    path = Path(text).expanduser()
    if path.is_absolute():
        return path
    root = portable_root()
    base = root if root is not None else home
    return Path(os.path.abspath(base / path))


def item_key(path: Path, prefix: str) -> str:
    return prefix + os.path.normcase(os.path.abspath(path))


def _fingerprint(path: Path) -> str:
    if path.is_symlink():
        target = os.readlink(path)
        digest = hashlib.sha256(os.fsencode(str(target))).hexdigest()
        return "symlink:" + digest
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        return f"other:{stat.S_IFMT(info.st_mode)}:{info.st_size}"
    if info.st_size > MAX_HASH_BYTES:
        return f"large:{info.st_size}:{getattr(info, 'st_mtime_ns', int(info.st_mtime))}"
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _skip_file(name: str) -> bool:
    return name.endswith((".pyc", ".pyo"))


class _Walk:
    def __init__(self, prefix: str) -> None:
        self.prefix = prefix
        self.items: dict[str, str] = {}
        self.errors: list[str] = []
        self.retain: list[str] = []
        self.count = 0
        self.truncated = False

    def add_file(self, path: Path) -> None:
        if self.count >= MAX_FILES:
            self.truncated = True
            return
        self.items[item_key(path, self.prefix)] = _fingerprint(path)
        self.count += 1

    def fail(self, path: Path, *, directory: bool) -> None:
        key = item_key(path, self.prefix)
        self.errors.append(f"not readable: {path.name}")
        if directory:
            self.retain.append("^" + key + os.sep)
            self.retain.append("=" + key + "||truncated")
        else:
            self.retain.append("=" + key)


def collect_paths(paths: list[Path], *, key_prefix: str = "file:") -> Snapshot:
    """Fingerprint ``paths``. Missing paths are absent, not errors."""
    walk = _Walk(key_prefix)
    for path in paths:
        _collect_one(path, walk)
    return Snapshot(
        items=walk.items,
        details={},
        errors=tuple(walk.errors),
        retain=tuple(walk.retain),
    )


def _collect_one(path: Path, walk: _Walk) -> None:
    try:
        if not os.path.lexists(path):
            return
        if path.is_symlink():
            walk.add_file(path)
            return
        if path.is_file():
            walk.add_file(path)
            return
        if path.is_dir():
            _collect_dir(path, walk)
            return
    except OSError:
        directory = False
        try:
            directory = path.is_dir()
        except OSError:
            directory = False
        walk.fail(path, directory=directory)


def _collect_dir(root: Path, walk: _Walk) -> None:
    truncated_key = item_key(root, walk.prefix) + "||truncated"

    def onerror(err: OSError) -> None:
        filename = getattr(err, "filename", None)
        if filename:
            walk.fail(Path(filename), directory=True)
        else:
            walk.fail(root, directory=True)

    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=onerror):
            kept: list[str] = []
            for name in dirnames:
                if name == "__pycache__":
                    continue
                candidate = Path(dirpath) / name
                try:
                    if candidate.is_symlink():
                        walk.add_file(candidate)
                        continue
                except OSError:
                    walk.fail(candidate, directory=True)
                    continue
                kept.append(name)
            dirnames[:] = kept
            for name in filenames:
                if _skip_file(name):
                    continue
                if walk.truncated or walk.count >= MAX_FILES:
                    walk.truncated = True
                    break
                candidate = Path(dirpath) / name
                try:
                    walk.add_file(candidate)
                except OSError:
                    walk.fail(candidate, directory=False)
            if walk.truncated:
                break
    except OSError:
        walk.fail(root, directory=True)
        return
    if walk.truncated:
        walk.items[truncated_key] = "truncated"
