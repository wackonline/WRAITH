import sqlite3

import pytest

from wraith.core.lifecycle import WraithCore
from wraith.db.migrate import current_version, migrate
from wraith.db.records import add_asset, add_finding, add_investigation
from wraith.errors import WraithError


def test_migration_is_forward_only_and_creates_tables(home):
    with WraithCore.initialize(home) as core:
        assert current_version(core.conn) == 8
        assert migrate(core.conn) == 8
        names = {
            row["name"]
            for row in core.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {
            "schema_migrations",
            "assets",
            "findings",
            "investigations",
            "events",
            "module_runs",
            "monitor_baselines",
            "action_runs",
            "decoys",
            "defense_state",
            "process_seen",
            "signature_cache",
            "connection_seen",
            "listener_baseline",
            "connection_meta",
            "connection_snapshot",
            "lockdowns",
            "lockdown_steps",
            "integrity_state",
        } <= names
        triggers = {
            row["name"]
            for row in core.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            )
        }
        assert {"events_no_update", "events_no_delete"} <= triggers
        mode = core.conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "delete"


def test_findings_keep_disposition_and_foreign_keys(home):
    with WraithCore.initialize(home) as core:
        asset_id = add_asset(core.conn, name="laptop", kind="host", locator="local")
        investigation_id = add_investigation(core.conn, title="posture")
        finding_id = add_finding(
            core.conn,
            title="data directory mode",
            severity="info",
            disposition="speculative",
            evidence="observed mode 0700",
            asset_id=asset_id,
            investigation_id=investigation_id,
            source_module="self_check",
        )
        row = core.conn.execute(
            "SELECT disposition, severity FROM findings WHERE id = ?", (finding_id,)
        ).fetchone()
        assert row["disposition"] == "speculative"
        assert row["severity"] == "info"
        with pytest.raises(WraithError):
            add_finding(
                core.conn,
                title="bad",
                severity="urgent",
                disposition="verified",
            )


def test_audit_triggers_block_rewrite(home):
    with WraithCore.initialize(home) as core:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            core.conn.execute("UPDATE events SET detail = 'changed' WHERE id = 1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            core.conn.execute("DELETE FROM events WHERE id = 1")
