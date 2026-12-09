"""Permission vocabulary. Modules declare these. The owner grants them.

The owner at the terminal is the authority for CLI commands. A module is
not the owner. A module runs only with permissions present in config, and
the default for every permission is deny.
"""

from __future__ import annotations

import re

from wraith.errors import WraithError

KNOWN_PERMISSIONS = frozenset(
    {
        "self:read",
        "assets:read",
        "assets:write",
        "findings:read",
        "findings:write",
        "investigations:read",
        "investigations:write",
        "audit:read",
        "backup:export",
        "backup:restore",
        "secrets:read",
        "secrets:write",
        "config:read",
        "host:files",
        "host:startup",
        "host:network",
        "host:logins",
        "host:antivirus",
        "host:decoys",
        "host:processes",
        "host:connections",
        "host:integrity",
        "action:holdfile",
        "action:firewallrule",
        "action:closeprogram",
        "action:offline",
    }
)

PERMISSION_HELP = {
    "self:read": "Read this installation's paths, file modes, and process counters",
    "assets:read": "Read the inventory of authorized assets",
    "assets:write": "Add or remove inventory records",
    "findings:read": "Read findings",
    "findings:write": "Record a finding",
    "investigations:read": "Read investigations",
    "investigations:write": "Open or update an investigation",
    "audit:read": "Read the audit log",
    "backup:export": "Create a backup archive",
    "backup:restore": "Restore a backup archive",
    "secrets:read": "Read a name from the encrypted secrets vault",
    "secrets:write": "Write or delete a vault entry",
    "config:read": "Read non-secret configuration",
    "host:files": "Hash configured files and report changes. Does not modify them.",
    "host:startup": "Read startup entries and report changes. Does not modify them.",
    "host:network": "Read listening ports and established connections. Does not connect or scan.",
    "host:logins": "Read sign-in sessions a normal user can see. Does not elevate.",
    "host:antivirus": "Read Windows Defender status. Does not change Defender.",
    "host:decoys": "Read decoy files and report changes. Does not modify them.",
    "host:processes": "List this computer's processes and report risky ones. Does not close them.",
    "host:connections": "List this computer's connections and report new ones. Does not block them.",
    "host:integrity": "Read WRAITH's own files, audit log, and database and report changes. Does not modify them.",
    "action:holdfile": "Move a confirmed file into the holding folder. Does not delete it.",
    "action:firewallrule": "Add or remove one WRAITH firewall rule. Does not change Defender.",
    "action:closeprogram": "Close one confirmed program. Does not close Windows or WRAITH.",
    "action:offline": "Turn this computer's own adapters off, and turn those same adapters back on.",
}

_MODULE_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def check_module_name(name: str) -> str:
    if not isinstance(name, str) or _MODULE_NAME.fullmatch(name) is None:
        raise WraithError(
            "module name must be lowercase letters, digits, and underscores, "
            "starting with a letter"
        )
    return name


def check_permission(permission: str) -> str:
    if permission not in KNOWN_PERMISSIONS:
        known = ", ".join(sorted(KNOWN_PERMISSIONS))
        raise WraithError(f"unknown permission {permission!r}. Known: {known}")
    return permission


def missing_permissions(
    required: frozenset[str] | set[str],
    granted: frozenset[str] | set[str],
) -> list[str]:
    """Permissions the module asked for and the owner has not granted."""
    return sorted(set(required) - set(granted))
