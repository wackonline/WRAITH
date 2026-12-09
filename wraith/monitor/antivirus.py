"""Windows Defender status. Read only.

The only command is ``powershell -NoProfile -Command`` with
``Get-MpComputerStatus | ConvertTo-Json``. This module never calls
``Set-MpPreference``, ``Start-MpScan``, or any other cmdlet that changes
Defender.
"""

from __future__ import annotations

import json

from wraith.errors import WraithError
from wraith.monitor.command import run_capture
from wraith.monitor.snapshot import Snapshot

POWERSHELL_ARGV = (
    "powershell",
    "-NoProfile",
    "-Command",
    "Get-MpComputerStatus | ConvertTo-Json",
)
_FIELDS = (
    "RealTimeProtectionEnabled",
    "AntivirusEnabled",
    "AMServiceEnabled",
    "AntispywareEnabled",
    "IoavProtectionEnabled",
)
_RETAIN = ("^av:",)


def _bool_text(value: object) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "false"}:
            return lowered
    return None


def parse_defender_status(text: str) -> tuple[dict[str, str], dict[str, str], str | None]:
    """Return items, details, and an error when real-time protection is absent."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise WraithError("defender status was not JSON") from exc
    if isinstance(data, list):
        data = data[0] if data else None
    if not isinstance(data, dict):
        raise WraithError("defender status was not an object")
    items: dict[str, str] = {}
    details: dict[str, str] = {}
    for name in _FIELDS:
        if name not in data:
            continue
        text_value = _bool_text(data[name])
        if text_value is None:
            continue
        key = "av:" + name
        items[key] = text_value
        details[key] = f"{name}={text_value}"
    missing = None
    if "av:RealTimeProtectionEnabled" not in items:
        missing = "RealTimeProtectionEnabled was not in the status"
    return items, details, missing


def _run_powershell() -> str:
    code, out, _err = run_capture(POWERSHELL_ARGV, timeout=45)
    if code != 0 or not out.strip():
        raise WraithError("defender status was not read")
    return out


def collect_antivirus(*, runner=None) -> Snapshot:
    """Read Defender status. A failed read does not mean protection is off."""
    try:
        text = (runner or _run_powershell)()
        items, details, missing = parse_defender_status(text)
    except (OSError, WraithError, UnicodeError, TypeError):
        return Snapshot(
            items={},
            details={},
            errors=("defender status was not read",),
            retain=_RETAIN,
        )
    errors = (missing,) if missing else ()
    return Snapshot(items=items, details=details, errors=errors, retain=())
