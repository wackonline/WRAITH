"""One arming switch for this computer. Missing or unreadable state is disarmed."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from wraith.db import immediate
from wraith.db.audit import append_event
from wraith.errors import WraithError
from wraith.timeutil import utc_now

DISARMED = "disarmed"
DRYRUN = "dryrun"
ARMED = "armed"
STATES = frozenset({DISARMED, DRYRUN, ARMED})
MAX_ARM_SECONDS = 24 * 60 * 60
_DURATION = re.compile(r"^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$")
_STAMP = "%Y-%m-%dT%H:%M:%SZ"


def parse_duration(text: str) -> int:
    """Return seconds for ``2h``, ``30m``, ``45s``, or ``2h30m``."""
    raw = text.strip().lower()
    match = _DURATION.fullmatch(raw)
    if match is None or not any(match.groups()):
        raise WraithError(
            "duration must look like 2h, 30m, or 45s. Nothing was changed."
        )
    hours = int(match.group(1) or 0)
    minutes = int(match.group(2) or 0)
    seconds = int(match.group(3) or 0)
    total = hours * 3600 + minutes * 60 + seconds
    if total <= 0:
        raise WraithError("duration must be longer than 0. Nothing was changed.")
    if total > MAX_ARM_SECONDS:
        raise WraithError(
            "duration cannot be longer than 24h. "
            "Use --no-expiry --i-understand for no expiry. Nothing was changed."
        )
    return total


def confirm_arm(typed: str | None, *, yes: bool) -> None:
    """Arming requires the word ARM, unless the caller already passed --yes."""
    if yes:
        return
    if (typed or "").strip() != "ARM":
        raise WraithError("Type ARM to arm. Nothing was changed.")


def _now(moment: datetime | None) -> datetime:
    if moment is None:
        return datetime.now(timezone.utc)
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(_STAMP)


def _parse_stamp(text: str) -> datetime:
    return datetime.strptime(text, _STAMP).replace(tzinfo=timezone.utc)


def _blank() -> dict:
    return {
        "state": DISARMED,
        "armed_until": "",
        "reason": "",
        "seconds_left": None,
        "label": "DISARMED",
    }


def _label(state: str, until: str, seconds_left: int | None) -> str:
    if state == DRYRUN:
        return "DRY RUN"
    if state == ARMED:
        if not until:
            return "ARMED until you disarm"
        left = 0 if seconds_left is None else seconds_left
        return f"ARMED {_format_left(left)} left"
    return "DISARMED"


def _format_left(seconds: int) -> str:
    seconds = max(0, int(seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _row(conn) -> sqlite3.Row | None:
    try:
        return conn.execute(
            """
            SELECT state, armed_until, reason
            FROM defense_state WHERE id = 1
            """
        ).fetchone()
    except sqlite3.Error:
        return None


def _public(state: str, until: str, reason: str, *, now: datetime | None = None) -> dict:
    seconds_left = None
    if state == ARMED and until:
        try:
            seconds_left = max(
                0, int((_parse_stamp(until) - _now(now)).total_seconds())
            )
        except ValueError:
            state = DISARMED
            until = ""
            seconds_left = None
    return {
        "state": state if state in STATES else DISARMED,
        "armed_until": until,
        "reason": reason,
        "seconds_left": seconds_left,
        "label": _label(state if state in STATES else DISARMED, until, seconds_left),
    }


def _audit(conn, *, old: str, new: str, until: str, reason: str) -> None:
    append_event(
        conn,
        actor="owner",
        action="defense.state",
        target=new,
        detail=json.dumps(
            {"old": old, "new": new, "until": until, "reason": reason},
            sort_keys=True,
        ),
        in_transaction=True,
    )


def _write(conn, state: str, until: str, reason: str, *, old: str) -> None:
    now = utc_now()
    with immediate(conn):
        conn.execute(
            """
            INSERT INTO defense_state (id, state, armed_until, reason, updated_at)
            VALUES (1, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                state = excluded.state,
                armed_until = excluded.armed_until,
                reason = excluded.reason,
                updated_at = excluded.updated_at
            """,
            (state, until, reason, now),
        )
        _audit(conn, old=old, new=state, until=until, reason=reason)


def read_state(conn, *, now: datetime | None = None) -> dict:
    """Current arming state. A missing or unreadable row is disarmed."""
    row = _row(conn)
    if row is None:
        return _blank()
    state = str(row["state"] or "")
    until = str(row["armed_until"] or "")
    reason = str(row["reason"] or "")
    if state not in STATES:
        _write(conn, DISARMED, "", "unreadable", old=DISARMED)
        return _blank()
    if state == ARMED and until:
        try:
            deadline = _parse_stamp(until)
        except ValueError:
            _write(conn, DISARMED, "", "unreadable", old=ARMED)
            return _blank()
        if _now(now) >= deadline:
            _write(conn, DISARMED, "", "expired", old=ARMED)
            found = _blank()
            found["reason"] = "expired"
            return found
    return _public(state, until, reason, now=now)


def set_state(
    conn,
    state: str,
    *,
    until: str = "",
    reason: str,
    now: datetime | None = None,
) -> dict:
    if state not in STATES:
        raise WraithError("unknown defense state. Nothing was changed.")
    current = read_state(conn, now=now)
    _write(conn, state, until, reason, old=current["state"])
    return read_state(conn, now=now)


def arm_for(
    conn,
    *,
    seconds: int | None,
    no_expiry: bool,
    reason: str,
    now: datetime | None = None,
) -> dict:
    if no_expiry:
        until = ""
    else:
        if seconds is None:
            raise WraithError("a duration is required. Nothing was changed.")
        if seconds <= 0 or seconds > MAX_ARM_SECONDS:
            raise WraithError(
                "duration must be between 1 second and 24h. Nothing was changed."
            )
        until = _stamp(_now(now) + timedelta(seconds=int(seconds)))
    return set_state(conn, ARMED, until=until, reason=reason, now=now)


def set_dryrun(conn, *, reason: str) -> dict:
    return set_state(conn, DRYRUN, until="", reason=reason)


def disarm(conn, *, reason: str) -> dict:
    return set_state(conn, DISARMED, until="", reason=reason)
