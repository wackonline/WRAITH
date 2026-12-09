"""Append-only audit log with a SHA-256 hash chain.

The chain shows whether a stored row still matches the row that was written.
An attacker who can rewrite the file and recompute every hash can produce a
new chain. Keep a previous head hash (status prints it, and each backup
records it) if you want to notice a full rewrite.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3

from wraith.errors import WraithError
from wraith.redact import redact
from wraith.timeutil import utc_now

GENESIS = "0" * 64
_DETAIL_LIMIT = 2000


def event_hash(payload: dict) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _payload(row: sqlite3.Row | dict) -> dict:
    return {
        "id": int(row["id"]),
        "ts": row["ts"],
        "actor": row["actor"],
        "action": row["action"],
        "target": row["target"],
        "detail": row["detail"],
        "prev_hash": row["prev_hash"],
    }


def append_event(
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    target: str = "",
    detail: str = "",
    in_transaction: bool = False,
) -> str:
    """Append one event. Returns the new head hash.

    When in_transaction is true, the caller already holds BEGIN IMMEDIATE and
    will commit. Otherwise this function commits its own transaction.
    """
    stored_detail = redact(detail)[:_DETAIL_LIMIT]
    if any(ord(ch) < 32 for ch in actor + action):
        raise WraithError("audit actor and action must be single-line text")
    own = not in_transaction
    if own:
        conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute(
            "SELECT id, hash FROM events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if row is None:
            next_id = 1
            prev = GENESIS
        else:
            next_id = int(row["id"]) + 1
            prev = str(row["hash"])
        body = {
            "id": next_id,
            "ts": utc_now(),
            "actor": actor,
            "action": action,
            "target": target,
            "detail": stored_detail,
            "prev_hash": prev,
        }
        digest = event_hash(body)
        conn.execute(
            """
            INSERT INTO events (id, ts, actor, action, target, detail, prev_hash, hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                body["id"],
                body["ts"],
                body["actor"],
                body["action"],
                body["target"],
                body["detail"],
                body["prev_hash"],
                digest,
            ),
        )
        if own:
            conn.execute("COMMIT")
    except Exception:
        if own:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        raise
    return digest


def verify_chain(conn: sqlite3.Connection) -> tuple[bool, str, str]:
    """Return (valid, message, head_hash). An empty log is valid."""
    try:
        rows = conn.execute(
            """
            SELECT id, ts, actor, action, target, detail, prev_hash, hash
            FROM events ORDER BY id
            """
        ).fetchall()
    except sqlite3.Error as exc:
        raise WraithError("audit log is not readable") from exc
    prev = GENESIS
    expected_id = 1
    for row in rows:
        if int(row["id"]) != expected_id:
            return False, f"gap before id {row['id']}", prev
        if row["prev_hash"] != prev:
            return False, f"prev_hash mismatch at id {row['id']}", prev
        digest = event_hash(_payload(row))
        if digest != row["hash"]:
            return False, f"hash mismatch at id {row['id']}", prev
        prev = str(row["hash"])
        expected_id += 1
    if not rows:
        return True, "no events", GENESIS
    return True, f"{len(rows)} events", prev


def verify_chain_from(conn: sqlite3.Connection, after_id: int) -> tuple[bool, str, str, int]:
    """Verify events after ``after_id``, continuing from that row's hash.

    Returns ``(valid, message, head_hash, last_id)``. ``after_id`` of 0 verifies
    the whole chain. A missing anchor row is a broken chain.
    """
    if after_id <= 0:
        valid, message, head = verify_chain(conn)
        row = conn.execute("SELECT MAX(id) AS n FROM events").fetchone()
        last = 0 if row is None or row["n"] is None else int(row["n"])
        return valid, message, head, last
    try:
        anchor = conn.execute(
            "SELECT id, hash FROM events WHERE id = ?",
            (int(after_id),),
        ).fetchone()
        rows = conn.execute(
            """
            SELECT id, ts, actor, action, target, detail, prev_hash, hash
            FROM events
            WHERE id > ?
            ORDER BY id
            """,
            (int(after_id),),
        ).fetchall()
    except sqlite3.Error as exc:
        raise WraithError("audit log is not readable") from exc
    if anchor is None:
        return False, f"missing event {after_id}", "", int(after_id)
    prev = str(anchor["hash"])
    expected_id = int(after_id) + 1
    for row in rows:
        if int(row["id"]) != expected_id:
            return False, f"gap before id {row['id']}", prev, int(after_id)
        if row["prev_hash"] != prev:
            return False, f"prev_hash mismatch at id {row['id']}", prev, int(after_id)
        digest = event_hash(_payload(row))
        if digest != row["hash"]:
            return False, f"hash mismatch at id {row['id']}", prev, int(after_id)
        prev = str(row["hash"])
        expected_id += 1
    last = int(after_id) if not rows else int(rows[-1]["id"])
    if not rows:
        return True, "no new events", prev, last
    return True, f"{len(rows)} new events", prev, last


def event_count(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()
    return int(row["n"])
