"""Automatic actions stay off. This module does not run an action."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone


def recent_action_count(conn, name: str, seconds: int) -> int:
    """How many stored runs of ``name`` fall inside the rate-limit window."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=int(seconds))
    count = 0
    rows = conn.execute(
        "SELECT created_at FROM action_runs WHERE action_name = ?",
        (name,),
    ).fetchall()
    for row in rows:
        try:
            stamp = datetime.strptime(row["created_at"], "%Y-%m-%dT%H:%M:%SZ")
        except (TypeError, ValueError):
            continue
        if stamp.replace(tzinfo=timezone.utc) >= cutoff:
            count += 1
    return count


def automatic_action_allowed(enabled: bool, *, recent_runs: int) -> bool:
    """False unless the owner turned the setting on and the rate limit is clear.

    Nothing in this build calls an action because this returns true. The
    setting and the limit are here for a later step.
    """
    if not enabled:
        return False
    if recent_runs > 0:
        return False
    return True
