"""Stored fingerprints for the monitor checks.

The first successful check writes a baseline and no findings. Later checks
compare against it. Rows may be replaced. The audit log, not this table, is
the evidence of what changed.
"""

from __future__ import annotations

import sqlite3

from wraith.db import immediate
from wraith.errors import WraithError
from wraith.checks import CHECKS
from wraith.timeutil import utc_now
SENTINEL = "__baseline__"
_KEY_LIMIT = 4096
_FINGERPRINT_LIMIT = 200


def _check_name(check_name: str) -> str:
    if check_name not in CHECKS():
        raise WraithError("unknown monitor check")
    return check_name


def load_baseline(
    conn: sqlite3.Connection, check_name: str
) -> tuple[bool, dict[str, str]]:
    """Return (established, fingerprints). The sentinel row is not included."""
    check_name = _check_name(check_name)
    try:
        rows = conn.execute(
            """
            SELECT item_key, fingerprint
            FROM monitor_baselines
            WHERE check_name = ?
            """,
            (check_name,),
        ).fetchall()
    except sqlite3.Error as exc:
        raise WraithError("monitor baseline is not readable") from exc
    established = False
    items: dict[str, str] = {}
    for row in rows:
        key = str(row["item_key"])
        if key == SENTINEL:
            established = True
            continue
        items[key] = str(row["fingerprint"])
    return established, items


def replace_baseline(
    conn: sqlite3.Connection, check_name: str, items: dict[str, str]
) -> None:
    """Replace one check's baseline, including the established marker."""
    check_name = _check_name(check_name)
    now = utc_now()
    rows: list[tuple[str, str]] = [(SENTINEL, "1")]
    for key in sorted(items):
        if key == SENTINEL:
            continue
        if not isinstance(key, str) or not isinstance(items[key], str):
            raise WraithError("monitor baseline entry is not text")
        if len(key) > _KEY_LIMIT or len(items[key]) > _FINGERPRINT_LIMIT:
            raise WraithError("monitor baseline entry is too long")
        if any(ord(ch) < 32 for ch in key):
            raise WraithError("monitor baseline key must be single-line text")
        rows.append((key, items[key]))
    try:
        with immediate(conn):
            conn.execute(
                "DELETE FROM monitor_baselines WHERE check_name = ?",
                (check_name,),
            )
            conn.executemany(
                """
                INSERT INTO monitor_baselines
                    (check_name, item_key, fingerprint, observed_at)
                VALUES (?, ?, ?, ?)
                """,
                [(check_name, key, fingerprint, now) for key, fingerprint in rows],
            )
    except sqlite3.Error as exc:
        raise WraithError("monitor baseline was not saved") from exc
