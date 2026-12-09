"""SQLite helpers shared by the schema, the audit log, and the inventory."""

from __future__ import annotations

from contextlib import contextmanager
from collections.abc import Iterator

import sqlite3

from wraith.db.connection import connect, database_path
from wraith.errors import WraithError

__all__ = ["connect", "database_path", "immediate"]


@contextmanager
def immediate(conn: sqlite3.Connection) -> Iterator[None]:
    """Hold a write lock for the body, then commit. Roll back on any error."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    else:
        try:
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise WraithError("database write failed") from exc
