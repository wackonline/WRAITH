"""Inventory of this computer. The parsers do not read the OS themselves."""

from __future__ import annotations

import sys

from wraith.errors import WraithError

_NOTE = "not read on this system"


def parse_inventory(payload: dict) -> dict:
    """Turn a collected object into a stable inventory. Unknown keys are ignored."""
    if not isinstance(payload, dict):
        raise WraithError("inventory was not an object")
    os_raw = payload.get("os") or {}
    if not isinstance(os_raw, dict):
        raise WraithError("inventory.os was not an object")
    return {
        "os": {
            "name": _text(os_raw.get("name")),
            "version": _text(os_raw.get("version")),
            "build": _text(os_raw.get("build")),
        },
        "programs": _rows(payload.get("programs"), ("name", "version", "publisher")),
        "startup": _rows(payload.get("startup"), ("name", "command")),
        "listening": _listeners(payload.get("listening")),
        "users": _users(payload.get("users")),
        "shares": _rows(payload.get("shares"), ("name", "path")),
        "features": _features(payload.get("features")),
        "note": _text(payload.get("note")),
    }


def empty_inventory(note: str = _NOTE) -> dict:
    return parse_inventory({"note": note})


def collect_inventory() -> dict:
    """Read this computer. Non-Windows returns an empty inventory and does not spawn a shell."""
    if sys.platform != "win32":
        return empty_inventory()
    from wraith.selfcheck.windows import read_inventory_payload

    return parse_inventory(read_inventory_payload())


def format_inventory(inventory: dict) -> str:
    lines = ["Inventory", ""]
    os_info = inventory["os"]
    if inventory.get("note"):
        lines.append(inventory["note"])
        lines.append("")
    lines.append(
        f"OS: {os_info['name'] or '(not read)'} version {os_info['version'] or '-'} "
        f"build {os_info['build'] or '-'}"
    )
    lines.append("")
    lines.append("Installed programs")
    lines.extend(_or_none(
        f"  {row['name']} {row['version']} ({row['publisher']})".rstrip()
        for row in inventory["programs"]
    ))
    lines.append("")
    lines.append("Startup")
    lines.extend(_or_none(f"  {row['name']}: {row['command']}" for row in inventory["startup"]))
    lines.append("")
    lines.append("Listening")
    lines.extend(
        _or_none(
            f"  {row['address']}:{row['port']} {row['program']}"
            for row in inventory["listening"]
        )
    )
    lines.append("")
    lines.append("Users")
    lines.extend(
        _or_none(
            f"  {row['name']} {'enabled' if row['enabled'] else 'disabled'} "
            f"groups: {', '.join(row['groups']) or '-'}"
            for row in inventory["users"]
        )
    )
    lines.append("")
    lines.append("Shares")
    lines.extend(_or_none(f"  {row['name']} {row['path']}" for row in inventory["shares"]))
    lines.append("")
    lines.append("Optional features")
    lines.extend(
        _or_none(
            f"  {row['name']} {'enabled' if row['enabled'] else 'disabled'}"
            for row in inventory["features"]
        )
    )
    return "\n".join(lines) + "\n"


def _text(value: object) -> str:
    if value is None:
        return ""
    return str(value).replace("\n", " ").strip()


def _rows(value: object, keys: tuple[str, ...]) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise WraithError("inventory list was not a list")
    rows = []
    for item in value:
        if not isinstance(item, dict):
            continue
        rows.append({key: _text(item.get(key)) for key in keys})
    return rows


def _listeners(value: object) -> list[dict]:
    rows = []
    for item in _rows(value, ("address", "port", "program")):
        try:
            port = int(item["port"])
        except ValueError:
            continue
        rows.append({"address": item["address"], "port": port, "program": item["program"]})
    return rows


def _users(value: object) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise WraithError("inventory list was not a list")
    rows = []
    for item in value:
        if not isinstance(item, dict):
            continue
        groups = item.get("groups") or []
        if not isinstance(groups, list):
            groups = []
        rows.append(
            {
                "name": _text(item.get("name")),
                "enabled": bool(item.get("enabled")),
                "groups": [_text(group) for group in groups if _text(group)],
            }
        )
    return rows


def _features(value: object) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise WraithError("inventory list was not a list")
    rows = []
    for item in value:
        if not isinstance(item, dict):
            continue
        rows.append({"name": _text(item.get("name")), "enabled": bool(item.get("enabled"))})
    return rows


def _or_none(lines) -> list[str]:
    found = [line for line in lines if line.strip()]
    return found or ["  (none)"]
