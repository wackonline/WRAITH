"""Local listeners and established connections. Read only.

The commands are ``netstat -ano`` and ``tasklist /fo csv``. ``netstat -b`` is
not used; it asks for administrator rights. Remote addresses are not stored.
A process name that was already seen, including as a listener, does not raise
a new connection finding when it connects again.
"""

from __future__ import annotations

import csv

from wraith.errors import WraithError
from wraith.monitor.command import run_capture
from wraith.monitor.snapshot import Snapshot
from wraith.redact import looks_like_secret, redact

NETSTAT_ARGV = ("netstat", "-ano")
TASKLIST_ARGV = ("tasklist", "/fo", "csv")
_RETAIN = ("^listen:", "^proc:")


def _one_line(text: str) -> str:
    cleaned = redact(text.replace("\r", " ").replace("\n", " "))
    if looks_like_secret(cleaned):
        return "[REDACTED]"
    return cleaned[:500]


def parse_tasklist(text: str) -> dict[str, str]:
    """Map PID to image name. Column order is image, then PID."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        raise WraithError("tasklist output is empty")
    start = 0
    for index, line in enumerate(lines):
        if "PID" in line and "," in line:
            start = index
            break
    reader = csv.reader(lines[start:])
    header = next(reader, None)
    if not header or len(header) < 2:
        raise WraithError("tasklist output has no header")
    found: dict[str, str] = {}
    for row in reader:
        if len(row) < 2:
            continue
        image = row[0].strip()
        pid = row[1].strip()
        if image and pid.isdigit():
            found[pid] = image
    return found


def parse_netstat(text: str) -> list[dict[str, str]]:
    """Return TCP listeners, UDP listeners, and established TCP rows.

    Other states (TIME_WAIT and the rest) are ignored.
    """
    rows: list[dict[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if not parts or parts[0].upper() not in {"TCP", "UDP"}:
            continue
        proto = parts[0].upper()
        if len(parts) < 4:
            continue
        local = parts[1]
        foreign = parts[2]
        if proto == "UDP":
            pid = parts[-1]
            state = "LISTENING"
        else:
            if len(parts) < 5:
                continue
            state = parts[-2].upper()
            pid = parts[-1]
            if state not in {"LISTENING", "ESTABLISHED"}:
                continue
        if not pid.isdigit():
            continue
        rows.append(
            {
                "proto": proto,
                "local": local,
                "foreign": foreign,
                "state": state,
                "pid": pid,
            }
        )
    return rows


def _image(pid: str, images: dict[str, str]) -> str:
    name = images.get(pid, "")
    if not name:
        return "pid:" + pid
    return name.casefold()


def build_network(netstat_text: str, tasklist_text: str) -> tuple[dict[str, str], dict[str, str]]:
    images = parse_tasklist(tasklist_text)
    items: dict[str, str] = {}
    details: dict[str, str] = {}
    for row in parse_netstat(netstat_text):
        name = _image(row["pid"], images)
        if row["state"] == "LISTENING":
            key = f"listen:{row['proto']}:{row['local']}:{name}"
            items[key] = "open"
            details[key] = _one_line(f"{row['proto']} {row['local']} {name}")
        elif row["state"] == "ESTABLISHED":
            key = "proc:" + name
            items[key] = "seen"
            details.setdefault(key, _one_line(f"established connection from {name}"))
        items.setdefault("proc:" + name, "seen")
    return items, details


def _failed() -> Snapshot:
    return Snapshot(
        items={},
        details={},
        errors=("network list was not read",),
        retain=_RETAIN,
    )


def collect_network(*, netstat_runner=None, tasklist_runner=None) -> Snapshot:
    """Read the local tables. A failed command keeps the previous baseline."""
    try:
        if netstat_runner is None:
            code, netstat_text, _err = run_capture(NETSTAT_ARGV)
            if code != 0:
                raise WraithError("netstat failed")
        else:
            netstat_text = netstat_runner()
        if tasklist_runner is None:
            code, tasklist_text, _err = run_capture(TASKLIST_ARGV)
            if code != 0:
                raise WraithError("tasklist failed")
        else:
            tasklist_text = tasklist_runner()
        items, details = build_network(netstat_text, tasklist_text)
    except (OSError, WraithError, UnicodeError, csv.Error, ValueError):
        return _failed()
    return Snapshot(items=items, details=details, errors=(), retain=())
