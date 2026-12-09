"""Inventory, findings, and module-run rows. Mutations append an audit event."""

from __future__ import annotations

import json
import re
import sqlite3

from wraith.db import immediate
from wraith.db.audit import append_event
from wraith.errors import WraithError
from wraith.redact import looks_like_secret, redact
from wraith.timeutil import utc_now

_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
_DISPOSITIONS = frozenset({"verified", "speculative"})
_KIND = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_TABLES = frozenset(
    {"assets", "findings", "investigations", "events", "module_runs"}
)


def _text(field: str, value: str, limit: int, *, allow_empty: bool) -> str:
    if not isinstance(value, str):
        raise WraithError(f"{field} must be text")
    cleaned = value.strip()
    if not cleaned and not allow_empty:
        raise WraithError(f"{field} is required")
    if len(cleaned) > limit:
        raise WraithError(f"{field} is longer than {limit} characters")
    if any(ord(ch) < 32 for ch in cleaned):
        raise WraithError(f"{field} must be single-line text")
    if looks_like_secret(cleaned):
        raise WraithError(f"{field} looks like a secret and was not stored")
    return cleaned


def _kind(value: str) -> str:
    cleaned = _text("kind", value, 32, allow_empty=False)
    if _KIND.fullmatch(cleaned) is None:
        raise WraithError(
            "kind must be lowercase letters, digits, '_' or '-', starting with a letter"
        )
    return cleaned


def _write_failed(exc: sqlite3.Error) -> WraithError:
    return WraithError("database write failed")


def add_asset(
    conn: sqlite3.Connection,
    *,
    name: str,
    kind: str,
    locator: str = "",
    description: str = "",
) -> int:
    name = _text("name", name, 80, allow_empty=False)
    kind = _kind(kind)
    locator = _text("locator", locator, 500, allow_empty=True)
    description = _text("description", description, 2000, allow_empty=True)
    now = utc_now()
    try:
        with immediate(conn):
            existing = conn.execute(
                "SELECT id FROM assets WHERE name = ? AND removed_at IS NULL",
                (name,),
            ).fetchone()
            if existing is not None:
                raise WraithError(f"asset {name!r} is already in the inventory")
            cursor = conn.execute(
                """
                INSERT INTO assets (name, kind, locator, description, authorized, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (name, kind, locator, description, now),
            )
            asset_id = int(cursor.lastrowid)
            append_event(
                conn,
                actor="owner",
                action="asset.add",
                target=name,
                detail=json.dumps(
                    {"id": asset_id, "kind": kind, "authorized": True},
                    sort_keys=True,
                ),
                in_transaction=True,
            )
    except sqlite3.Error as exc:
        raise _write_failed(exc) from exc
    return asset_id


def list_assets(
    conn: sqlite3.Connection, *, include_removed: bool = False
) -> list[sqlite3.Row]:
    if include_removed:
        return list(conn.execute("SELECT * FROM assets ORDER BY id").fetchall())
    return list(
        conn.execute(
            "SELECT * FROM assets WHERE removed_at IS NULL AND authorized = 1 ORDER BY id"
        ).fetchall()
    )


def remove_asset(conn: sqlite3.Connection, name: str) -> None:
    name = _text("name", name, 80, allow_empty=False)
    now = utc_now()
    try:
        with immediate(conn):
            row = conn.execute(
                "SELECT id FROM assets WHERE name = ? AND removed_at IS NULL",
                (name,),
            ).fetchone()
            if row is None:
                raise WraithError(f"asset {name!r} is not in the inventory")
            conn.execute(
                "UPDATE assets SET removed_at = ? WHERE id = ?",
                (now, int(row["id"])),
            )
            append_event(
                conn,
                actor="owner",
                action="asset.remove",
                target=name,
                detail=json.dumps({"id": int(row["id"])}, sort_keys=True),
                in_transaction=True,
            )
    except sqlite3.Error as exc:
        raise _write_failed(exc) from exc


def add_finding(
    conn: sqlite3.Connection,
    *,
    title: str,
    summary: str = "",
    severity: str,
    disposition: str,
    evidence: str = "",
    asset_id: int | None = None,
    investigation_id: int | None = None,
    source_module: str = "",
    actor: str = "owner",
) -> int:
    title = _text("title", title, 160, allow_empty=False)
    summary = _text("summary", summary, 2000, allow_empty=True)
    evidence = _text("evidence", evidence, 4000, allow_empty=True)
    if severity not in _SEVERITIES:
        raise WraithError("severity must be info, low, medium, high, or critical")
    if disposition not in _DISPOSITIONS:
        raise WraithError("disposition must be verified or speculative")
    source_module = _text("source_module", source_module, 64, allow_empty=True)
    now = utc_now()
    try:
        with immediate(conn):
            cursor = conn.execute(
                """
                INSERT INTO findings (
                    asset_id, investigation_id, title, summary, severity,
                    disposition, evidence, source_module, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    asset_id,
                    investigation_id,
                    title,
                    summary,
                    severity,
                    disposition,
                    evidence,
                    source_module,
                    now,
                ),
            )
            finding_id = int(cursor.lastrowid)
            append_event(
                conn,
                actor=actor,
                action="finding.add",
                target=str(finding_id),
                detail=json.dumps(
                    {
                        "severity": severity,
                        "disposition": disposition,
                        "title": title,
                    },
                    sort_keys=True,
                ),
                in_transaction=True,
            )
    except sqlite3.Error as exc:
        raise _write_failed(exc) from exc
    return finding_id


def list_findings(
    conn: sqlite3.Connection,
    *,
    severity: str | None = None,
    disposition: str | None = None,
) -> list[sqlite3.Row]:
    clauses: list[str] = []
    params: list[str] = []
    if severity is not None:
        if severity not in _SEVERITIES:
            raise WraithError("severity must be info, low, medium, high, or critical")
        clauses.append("f.severity = ?")
        params.append(severity)
    if disposition is not None:
        if disposition not in _DISPOSITIONS:
            raise WraithError("disposition must be verified or speculative")
        clauses.append("f.disposition = ?")
        params.append(disposition)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return list(
        conn.execute(
            f"""
            SELECT f.id, f.title, f.summary, f.severity, f.disposition,
                   f.evidence, f.source_module, f.created_at, f.asset_id,
                   a.name AS asset_name
            FROM findings f
            LEFT JOIN assets a ON a.id = f.asset_id
            {where}
            ORDER BY f.id
            """,
            params,
        ).fetchall()
    )


def add_investigation(conn: sqlite3.Connection, *, title: str, notes: str = "") -> int:
    title = _text("title", title, 160, allow_empty=False)
    notes = _text("notes", notes, 2000, allow_empty=True)
    now = utc_now()
    try:
        with immediate(conn):
            cursor = conn.execute(
                """
                INSERT INTO investigations (title, status, notes, created_at, updated_at)
                VALUES (?, 'open', ?, ?, ?)
                """,
                (title, notes, now, now),
            )
            investigation_id = int(cursor.lastrowid)
            append_event(
                conn,
                actor="owner",
                action="investigation.add",
                target=str(investigation_id),
                detail=json.dumps({"title": title}, sort_keys=True),
                in_transaction=True,
            )
    except sqlite3.Error as exc:
        raise _write_failed(exc) from exc
    return investigation_id


def start_module_run(conn: sqlite3.Connection, module_name: str) -> int:
    now = utc_now()
    try:
        with immediate(conn):
            cursor = conn.execute(
                """
                INSERT INTO module_runs (module_name, started_at, status, detail)
                VALUES (?, ?, 'running', '')
                """,
                (module_name, now),
            )
            return int(cursor.lastrowid)
    except sqlite3.Error as exc:
        raise _write_failed(exc) from exc


def finish_module_run(
    conn: sqlite3.Connection,
    run_id: int,
    *,
    status: str,
    detail: str,
    in_transaction: bool = False,
) -> None:
    if status not in {"ok", "error", "denied"}:
        raise WraithError("module run status is not valid")
    stored = redact(detail)[:2000]

    def _update() -> None:
        cursor = conn.execute(
            """
            UPDATE module_runs
            SET status = ?, detail = ?, finished_at = ?
            WHERE id = ?
            """,
            (status, stored, utc_now(), run_id),
        )
        if cursor.rowcount != 1:
            raise WraithError("module run was not recorded")

    if in_transaction:
        _update()
        return
    try:
        with immediate(conn):
            _update()
    except sqlite3.Error as exc:
        raise _write_failed(exc) from exc


def count_rows(conn: sqlite3.Connection, table: str) -> int:
    if table not in _TABLES:
        raise WraithError("unknown table")
    if table == "assets":
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM assets WHERE removed_at IS NULL AND authorized = 1"
        ).fetchone()
    else:
        row = conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()
    return int(row["n"])
