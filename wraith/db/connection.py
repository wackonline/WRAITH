"""SQLite connection for the data directory. One file, DELETE journal mode."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from wraith.errors import WraithError

DB_FILENAME = "wraith.db"


def database_path(home: Path) -> Path:
    return home / DB_FILENAME


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        conn = sqlite3.connect(path)
    except sqlite3.Error as exc:
        raise WraithError("database is not usable") from exc
    conn.row_factory = sqlite3.Row
    # Autocommit. Writers open an explicit BEGIN IMMEDIATE.
    conn.isolation_level = None
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 3000")
        mode = conn.execute("PRAGMA journal_mode = DELETE").fetchone()
    except sqlite3.Error as exc:
        conn.close()
        raise WraithError("database is not usable") from exc
    if mode is None or str(mode[0]).lower() != "delete":
        conn.close()
        raise WraithError("database did not switch to DELETE journal mode")
    return conn
