"""Recent sign-in facts a normal user can read. Nothing here needs admin.

Collected:
- ``query user`` for sessions this account is allowed to see. Idle time is
  ignored because it changes while the owner is away from the keyboard.
- ``LastLoggedOnSAMUser`` or ``LastLoggedOnUser`` under
  ``HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI``,
  opened with KEY_READ only.

Not collected, because a standard account cannot read them and this check
does not elevate:
- the Security event log (4624, 4625, 4634, 4648), including
  ``wevtutil qe Security`` and ``Get-WinEvent -LogName Security``
- ``net session``
- ``auditpol``

Failed sign-ins and sign-ins that have already ended are in the Security log.
They are not visible here.
"""

from __future__ import annotations

import hashlib
import re

from wraith.errors import WraithError
from wraith.monitor.command import run_capture
from wraith.monitor.snapshot import Snapshot
from wraith.redact import looks_like_secret, redact

QUERY_ARGV = ("query", "user")
LOGON_UI = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI"
_LAST_VALUES = ("LastLoggedOnSAMUser", "LastLoggedOnUser")
_SESSION = re.compile(
    r"^>?\s*(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+)$"
)


def _one_line(text: str) -> str:
    cleaned = redact(text.replace("\r", " ").replace("\n", " "))
    if looks_like_secret(cleaned):
        return "[REDACTED]"
    return cleaned[:500]


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def parse_query_user(text: str) -> list[dict[str, str]]:
    """Parse ``query user``. Returns an empty list for an empty session table."""
    found: list[dict[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.upper().startswith("USERNAME"):
            continue
        if line.startswith(">"):
            line = line[1:].strip()
        parts = re.split(r"\s{2,}", line)
        if len(parts) >= 6 and parts[2].isdigit():
            username, session, sid, state, _idle, logon = (
                parts[0],
                parts[1],
                parts[2],
                parts[3],
                parts[4],
                " ".join(parts[5:]).strip(),
            )
        else:
            match = _SESSION.match(raw.strip())
            if match is None:
                continue
            username, session, sid, state, _idle, logon = match.groups()
            username = username[1:] if username.startswith(">") else username
        if not sid.isdigit() or not username:
            continue
        found.append(
            {
                "user": username,
                "session": session,
                "id": sid,
                "state": state,
                "logon": logon.strip(),
            }
        )
    return found


def sessions_from_text(text: str) -> tuple[dict[str, str], dict[str, str]]:
    items: dict[str, str] = {}
    details: dict[str, str] = {}
    for row in parse_query_user(text):
        key = f"session:{row['user'].casefold()}:{row['id']}"
        items[key] = _digest(f"{row['state']}|{row['logon']}")
        details[key] = _one_line(
            f"{row['user']} {row['session']} {row['state']} {row['logon']}"
        )
    return items, details


def read_last_user(reg=None) -> tuple[str | None, str | None, tuple[str, ...]]:
    """Return (value, error, retain rules). Opens the key read-only."""
    if reg is None:
        try:
            import winreg as reg
        except ImportError:
            return None, "registry is not available on this system", ("^last-user",)
    try:
        key = reg.OpenKey(reg.HKEY_LOCAL_MACHINE, LOGON_UI, 0, reg.KEY_READ)
    except FileNotFoundError:
        return None, None, ()
    except OSError:
        return None, "last logged-on user was not readable", ("^last-user",)
    try:
        for name in _LAST_VALUES:
            try:
                data, _typ = reg.QueryValueEx(key, name)
            except FileNotFoundError:
                continue
            except OSError:
                return None, "last logged-on user was not readable", ("^last-user",)
            if isinstance(data, str) and data.strip():
                return data.strip(), None, ()
        return None, None, ()
    finally:
        reg.CloseKey(key)


def _run_query_user() -> str:
    code, out, err = run_capture(QUERY_ARGV)
    combined = (out + "\n" + err).lower()
    if code == 0:
        return out
    if code == 1 and "no user exists" in combined:
        return ""
    raise WraithError("query user failed")


def collect_logins(*, query_runner=None, reg=None) -> Snapshot:
    """Read sessions and the last interactive user. Does not elevate."""
    items: dict[str, str] = {}
    details: dict[str, str] = {}
    errors: list[str] = []
    retain: list[str] = []
    try:
        text = (query_runner or _run_query_user)()
        session_items, session_details = sessions_from_text(text)
        items.update(session_items)
        details.update(session_details)
    except (OSError, WraithError, UnicodeError):
        errors.append("sign-in sessions were not read")
        retain.append("^session:")
    value, error, rules = read_last_user(reg)
    if error:
        errors.append(error)
        retain.extend(rules)
    elif value:
        items["last-user"] = _digest(value.casefold())
        details["last-user"] = _one_line(value)
    return Snapshot(
        items=items,
        details=details,
        errors=tuple(errors),
        retain=tuple(retain),
    )
