"""Move a file into a holding folder. The file is never deleted."""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
from pathlib import Path

from wraith.errors import WraithError
from wraith.timeutil import utc_now

_CHUNK = 1024 * 1024


def holding_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA", "").strip()
    if local:
        return Path(local) / "WRAITH" / "holding"
    return Path.home() / ".local" / "WRAITH" / "holding"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def icacls_argv(path: Path, user: str) -> list[str]:
    """Read-only grant for the user, which drops execute on that file."""
    return ["icacls", str(path), "/grant:r", f"{user}:(R)"]


def _refuse_system_path(path: Path) -> None:
    parts = {piece.lower() for piece in path.parts}
    if "windows" in parts or "system32" in parts or "syswow64" in parts:
        raise WraithError(
            "that path is not one of your own files. Nothing was moved."
        )


def hold_file(path: Path, *, holding: Path | None = None) -> dict[str, str]:
    """Move ``path`` into the holding folder. Returns the undo record."""
    source = path.expanduser()
    if source.is_symlink():
        raise WraithError("that path is not a file. Nothing was moved.")
    try:
        source = source.resolve()
    except OSError as exc:
        raise WraithError("that path could not be read. Nothing was moved.") from exc
    if not source.is_file():
        raise WraithError("that path is not a file. Nothing was moved.")
    _refuse_system_path(source)
    folder = holding if holding is not None else holding_dir()
    folder.mkdir(parents=True, exist_ok=True)
    digest = sha256_file(source)
    destination = _destination(folder, source.name)
    shutil.move(str(source), str(destination))
    note = _drop_execute(destination)
    return {
        "original": str(source),
        "held": str(destination),
        "sha256": digest,
        "held_at": utc_now(),
        "execute": note,
    }


def restore_file(record: dict[str, str]) -> str:
    """Move a held file back. Refuses a hash mismatch or an occupied path."""
    held = Path(record["held"])
    original = Path(record["original"])
    expected = record["sha256"]
    if held.is_symlink() or not held.is_file():
        raise WraithError("the held file is missing. Nothing was restored.")
    actual = sha256_file(held)
    if actual != expected:
        raise WraithError(
            "the held file does not match the recorded hash. Nothing was restored."
        )
    if original.exists():
        raise WraithError(
            "the original path already has a file. Nothing was restored."
        )
    original.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(held), str(original))
    return str(original)


def _destination(folder: Path, name: str) -> Path:
    candidate = folder / f"{name}.held"
    if not candidate.exists():
        return candidate
    stamp = utc_now().replace(":", "").replace("-", "")
    for suffix in ("", "-2", "-3", "-4", "-5"):
        candidate = folder / f"{name}-{stamp}{suffix}.held"
        if not candidate.exists():
            return candidate
    raise WraithError("the holding folder could not take this file. Nothing was moved.")


def _drop_execute(path: Path) -> str:
    try:
        if sys.platform == "win32":
            return _icacls(path)
        mode = path.stat().st_mode
        path.chmod(mode & ~0o111)
        return "cleared"
    except OSError:
        return "unchanged"


def _icacls(path: Path) -> str:
    import subprocess

    user = os.environ.get("USERNAME", "").strip() or "Users"
    try:
        proc = subprocess.run(
            icacls_argv(path, user),
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unchanged"
    if proc.returncode != 0:
        return "unchanged"
    return "cleared"
