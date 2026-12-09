"""Read startup entries. This module never creates, changes, or deletes them.

Sources, all read-only:
- HKCU and HKLM Run and RunOnce (winreg.KEY_READ)
- the per-user and common Startup folders
- ``schtasks /query /fo csv``

Next-run and last-run columns are ignored so a clock change is not a finding.
A source that cannot be read keeps its previous baseline instead of looking
like every entry was removed.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from wraith.errors import WraithError
from wraith.monitor.hashing import collect_paths
from wraith.monitor.snapshot import Snapshot
from wraith.redact import looks_like_secret, redact

RUN_KEYS = (
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
)

_VOLATILE = frozenset(
    {
        "Next Run Time",
        "Last Run Time",
        "Last Result",
        "Start Time",
        "Start Date",
        "End Date",
    }
)

_SCHTASKS = ("schtasks", "/query", "/fo", "csv")


def default_startup_folders() -> list[Path]:
    if sys.platform != "win32":
        return []
    folders: list[Path] = []
    appdata = os.environ.get("APPDATA", "").strip()
    programdata = os.environ.get("PROGRAMDATA", "").strip()
    if appdata:
        folders.append(
            Path(appdata)
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "Startup"
        )
    if programdata:
        folders.append(
            Path(programdata)
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "Startup"
        )
    return folders


def _reg_bytes(data: object) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, int) and not isinstance(data, bool):
        return str(data).encode("utf-8")
    return str(data).encode("utf-8", errors="replace")


def _one_line(text: str, limit: int = 500) -> str:
    cleaned = redact(text.replace("\r", " ").replace("\n", " "))
    if looks_like_secret(cleaned):
        return "[REDACTED]"
    return cleaned[:limit]


def _reg_detail(name: object, data: object) -> str:
    if isinstance(data, bytes):
        shown = f"binary ({len(data)} bytes)"
    else:
        shown = str(data)
    return _one_line(f"{name}={shown}")


def read_run_keys(reg=None) -> tuple[dict[str, str], dict[str, str], list[str], list[str]]:
    """Return items, details, errors, and retain rules. Opens keys with KEY_READ."""
    if reg is None:
        try:
            import winreg as reg
        except ImportError:
            return {}, {}, ["registry is not available on this system"], ["^reg:"]
    hives = {
        "HKCU": reg.HKEY_CURRENT_USER,
        "HKLM": reg.HKEY_LOCAL_MACHINE,
    }
    items: dict[str, str] = {}
    details: dict[str, str] = {}
    errors: list[str] = []
    retain: list[str] = []
    for label, subkey in RUN_KEYS:
        hive = hives[label]
        prefix = f"reg:{label}\\{subkey}\\"
        try:
            key = reg.OpenKey(hive, subkey, 0, reg.KEY_READ)
        except FileNotFoundError:
            continue
        except OSError:
            errors.append(f"registry key not readable: {label}\\{subkey}")
            retain.append("^" + prefix)
            continue
        try:
            index = 0
            while True:
                try:
                    name, data, _typ = reg.EnumValue(key, index)
                except OSError:
                    break
                item = prefix + str(name)
                items[item] = hashlib.sha256(_reg_bytes(data)).hexdigest()
                details[item] = _reg_detail(name, data)
                index += 1
        finally:
            reg.CloseKey(key)
    return items, details, errors, retain


def parse_schtasks_csv(text: str) -> dict[str, tuple[str, str]]:
    """Map ``task:<name>`` to (fingerprint, redacted detail).

    Raises WraithError when the header is missing so a failed query is not
    treated as an empty task list.
    """
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if "TaskName" in line and "," in line:
            start = index
            break
    if start is None:
        raise WraithError("schtasks output has no header")
    reader = csv.DictReader(lines[start:])
    found: dict[str, tuple[str, str]] = {}
    for row in reader:
        if not row:
            continue
        name = (row.get("TaskName") or "").strip()
        if not name:
            continue
        stable: dict[str, str] = {}
        for key, value in row.items():
            if key is None or key in _VOLATILE:
                continue
            stable[str(key)] = "" if value is None else str(value).strip()
        payload = json.dumps(stable, sort_keys=True, ensure_ascii=False)
        fingerprint = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        status = (row.get("Status") or "").strip()
        action = (row.get("Task To Run") or "").strip()
        detail_parts = [f"task {name}", f"status {status}"]
        if action:
            detail_parts.append(f"action {action}")
        found["task:" + name] = (fingerprint, _one_line(" | ".join(detail_parts)))
    return found


def _decode_output(data: bytes) -> str:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("utf-16", errors="replace")


def _run_schtasks() -> str:
    kwargs: dict = {
        "args": list(_SCHTASKS),
        "capture_output": True,
        "timeout": 30,
        "check": False,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    proc = subprocess.run(**kwargs)
    if proc.returncode != 0:
        raise WraithError("schtasks query failed")
    return _decode_output(proc.stdout or b"")


def query_scheduled_tasks(runner=None) -> tuple[dict[str, str], dict[str, str], str | None]:
    """Return items, details, and an error string when the query did not succeed."""
    try:
        text = (runner or _run_schtasks)()
        parsed = parse_schtasks_csv(text)
    except (OSError, WraithError, subprocess.TimeoutExpired, csv.Error, UnicodeError):
        return {}, {}, "scheduled task list was not read"
    items = {key: pair[0] for key, pair in parsed.items()}
    details = {key: pair[1] for key, pair in parsed.items()}
    return items, details, None


def collect_startup(
    *,
    reg=None,
    folders: list[Path] | None = None,
    task_runner=None,
) -> Snapshot:
    """Read every startup source. ``reg`` and ``task_runner`` exist so tests can mock them."""
    items: dict[str, str] = {}
    details: dict[str, str] = {}
    errors: list[str] = []
    retain: list[str] = []

    reg_items, reg_details, reg_errors, reg_retain = read_run_keys(reg)
    items.update(reg_items)
    details.update(reg_details)
    errors.extend(reg_errors)
    retain.extend(reg_retain)

    folder_paths = default_startup_folders() if folders is None else folders
    if folder_paths:
        folder_snapshot = collect_paths(folder_paths, key_prefix="folder:")
        items.update(folder_snapshot.items)
        errors.extend(folder_snapshot.errors)
        retain.extend(folder_snapshot.retain)

    task_items, task_details, task_error = query_scheduled_tasks(task_runner)
    if task_error:
        errors.append(task_error)
        retain.append("^task:")
    else:
        items.update(task_items)
        details.update(task_details)

    return Snapshot(
        items=items,
        details=details,
        errors=tuple(errors),
        retain=tuple(retain),
    )
