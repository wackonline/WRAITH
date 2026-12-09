from wraith.core.lifecycle import WraithCore
from wraith.db.audit import GENESIS, event_hash, verify_chain
from wraith.db.records import add_asset


def test_hash_is_independent_of_dict_order():
    body = {
        "id": 1,
        "ts": "2026-01-01T00:00:00Z",
        "actor": "owner",
        "action": "core.init",
        "target": "",
        "detail": "",
        "prev_hash": GENESIS,
    }
    reversed_body = {key: body[key] for key in reversed(body)}
    assert event_hash(body) == event_hash(reversed_body)


def test_chain_verifies_and_detects_tampering(home):
    with WraithCore.initialize(home) as core:
        add_asset(core.conn, name="laptop", kind="host")
        add_asset(core.conn, name="drive", kind="disk", locator="external")
        valid, detail, head = verify_chain(core.conn)
        assert valid is True
        assert head != GENESIS
        assert "events" in detail
        rows = core.conn.execute(
            "SELECT id, prev_hash, hash FROM events ORDER BY id"
        ).fetchall()
        assert rows[0]["prev_hash"] == GENESIS
        assert rows[1]["prev_hash"] == rows[0]["hash"]

        core.conn.execute("DROP TRIGGER events_no_update")
        core.conn.execute("UPDATE events SET detail = 'tampered' WHERE id = 1")
        valid, message, _head = verify_chain(core.conn)
        assert valid is False
        assert "hash mismatch" in message


def test_gap_breaks_the_chain(home):
    with WraithCore.initialize(home) as core:
        add_asset(core.conn, name="laptop", kind="host")
        core.conn.execute("DROP TRIGGER events_no_delete")
        core.conn.execute("DELETE FROM events WHERE id = 1")
        valid, message, _head = verify_chain(core.conn)
        assert valid is False
        assert "gap" in message or "prev_hash" in message


def test_cli_verify_reports_a_broken_chain(home):
    from wraith.cli import main

    assert main(["--home", str(home), "init"]) == 0
    with WraithCore.open(home) as core:
        core.conn.execute("DROP TRIGGER events_no_update")
        core.conn.execute("UPDATE events SET detail = 'tampered' WHERE id = 1")
    assert main(["--home", str(home), "audit", "verify"]) == 1
