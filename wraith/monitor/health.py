"""Whether the monitor has finished a cycle recently. This does not start it."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

_STAMP = "%Y-%m-%dT%H:%M:%SZ"


def monitor_health(
    conn: sqlite3.Connection,
    *,
    interval_seconds: int,
    check_names: tuple[str, ...],
    now: datetime | None = None,
) -> dict:
    """Stale when the newest finished check is older than three intervals."""
    limit = 3 * max(1, int(interval_seconds))
    last = _last_finish(conn, check_names)
    if last is None:
        return {
            "stale": False,
            "last_check": "",
            "limit_seconds": limit,
            "message": "",
        }
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    try:
        finished = datetime.strptime(last, _STAMP).replace(tzinfo=timezone.utc)
    except ValueError:
        return {
            "stale": True,
            "last_check": last,
            "limit_seconds": limit,
            "message": (
                "monitor has not finished a cycle recently. "
                "It starts again at login."
            ),
        }
    age = int((moment - finished).total_seconds())
    if age > limit:
        return {
            "stale": True,
            "last_check": last,
            "limit_seconds": limit,
            "message": (
                f"monitor has not finished a cycle in {age}s "
                f"(limit {limit}s). It starts again at login."
            ),
        }
    return {
        "stale": False,
        "last_check": last,
        "limit_seconds": limit,
        "message": "",
    }


def _last_finish(conn: sqlite3.Connection, check_names: tuple[str, ...]) -> str | None:
    if not check_names:
        return None
    try:
        row = conn.execute(
            f"""
            SELECT MAX(finished_at) AS ts
            FROM module_runs
            WHERE finished_at IS NOT NULL
              AND module_name IN ({", ".join("?" for _ in check_names)})
            """,
            check_names,
        ).fetchone()
    except sqlite3.Error:
        return None
    if row is None or row["ts"] is None:
        return None
    return str(row["ts"])
