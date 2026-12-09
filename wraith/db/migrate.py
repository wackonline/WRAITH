"""Forward-only schema migrations. Applied versions are recorded and never re-run."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from wraith.db import immediate
from wraith.errors import WraithError
from wraith.timeutil import utc_now

_MIGRATIONS = (
    (1, "001_init"),
    (2, "002_monitor"),
    (3, "003_actions"),
    (4, "004_defense"),
    (5, "005_processes"),
    (6, "006_connections"),
    (7, "007_lockdown"),
    (8, "008_integrity"),
)


def _sql(name: str) -> str:
    path = Path(__file__).resolve().parent / "migrations" / f"{name}.sql"
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise WraithError(f"missing migration {name}") from exc


def _statements(script: str) -> list[str]:
    """Split a SQL script the way SQLite does, so trigger bodies stay intact."""
    buffer = ""
    found: list[str] = []
    for line in script.splitlines(keepends=True):
        buffer += line
        if sqlite3.complete_statement(buffer):
            text = buffer.strip()
            if text:
                found.append(text)
            buffer = ""
    leftover = buffer.strip()
    if leftover:
        raise WraithError("migration SQL is incomplete")
    return found


def current_version(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'"
    ).fetchone()
    if row is None:
        return 0
    found = conn.execute("SELECT MAX(version) AS version FROM schema_migrations").fetchone()
    if found is None or found["version"] is None:
        return 0
    return int(found["version"])


def migrate(conn: sqlite3.Connection) -> int:
    applied = current_version(conn)
    for version, name in _MIGRATIONS:
        if version <= applied:
            continue
        if version != applied + 1:
            raise WraithError(
                f"migration {version} is not the next version after {applied}"
            )
        statements = _statements(_sql(name))
        try:
            with immediate(conn):
                for statement in statements:
                    conn.execute(statement)
                conn.execute(
                    """
                    INSERT INTO schema_migrations (version, name, applied_at)
                    VALUES (?, ?, ?)
                    """,
                    (version, name, utc_now()),
                )
        except WraithError:
            raise
        except sqlite3.Error as exc:
            raise WraithError(f"migration {name} failed") from exc
        applied = version
    return applied
