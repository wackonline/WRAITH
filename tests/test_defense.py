"""Arming switch and dry-run policy. OS commands are mocked."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from wraith.actions.arming import arm_for, parse_duration, read_state
from wraith.actions.policy import match_policy, validate_policy
from wraith.actions.respond import respond_to_new_findings
from wraith.actions.runner import perform
from wraith.cli import main
from wraith.config import load_config, save_config
from wraith.core.lifecycle import WraithCore
from wraith.db.audit import verify_chain
from wraith.db.records import add_finding
from wraith.errors import WraithError

HEADER = "Admin State    State          Type             Interface Name"
START = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def _grant(home: Path, *permissions: str) -> None:
    for permission in permissions:
        assert main(["--home", str(home), "module", "grant", "actions", permission]) == 0


def _events(home: Path):
    with WraithCore.open(home) as core:
        return [
            (row["action"], row["detail"])
            for row in core.conn.execute("SELECT action, detail FROM events ORDER BY id")
        ]


def _finding(core, *, source: str, title: str, evidence: str, severity: str = "high") -> int:
    return add_finding(
        core.conn,
        title=title,
        severity=severity,
        disposition="verified",
        evidence=evidence,
        source_module=source,
        actor="test",
    )


def _interface_text() -> str:
    name_at = HEADER.index("Interface Name")
    state_at = HEADER.index("State", HEADER.index("Admin State") + len("Admin State"))
    pad = [" "] * name_at
    for offset, char in enumerate("Connected"):
        pad[state_at + offset] = char
    return "\n".join([HEADER, "-" * len(HEADER), "".join(pad) + "Ethernet"])


def test_default_missing_and_unreadable_state_are_disarmed(home):
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "defense", "status"]) == 0
    with WraithCore.open(home) as core:
        assert read_state(core.conn)["state"] == "disarmed"
        core.conn.execute("DROP TABLE defense_state")
        assert read_state(core.conn)["state"] == "disarmed"
        core.conn.execute(
            """
            CREATE TABLE defense_state (
                id INTEGER PRIMARY KEY,
                state TEXT NOT NULL,
                armed_until TEXT,
                reason TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            )
            """
        )
        core.conn.execute(
            """
            INSERT INTO defense_state (id, state, armed_until, reason, updated_at)
            VALUES (1, 'armed', 'not-a-time', '', '2026-01-01T00:00:00Z')
            """
        )
        core.conn.commit()
        assert read_state(core.conn)["state"] == "disarmed"
    assert any(
        action == "defense.state" and '"reason": "unreadable"' in detail
        for action, detail in _events(home)
    )


def test_arm_requires_a_duration_and_expiry_is_audited(home):
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "defense", "arm", "--yes"]) == 1
    assert main(["--home", str(home), "defense", "arm", "--for", "25h", "--yes"]) == 1
    assert main(["--home", str(home), "defense", "arm", "--no-expiry", "--yes"]) == 1
    assert (
        main(
            [
                "--home",
                str(home),
                "defense",
                "arm",
                "--no-expiry",
                "--i-understand",
                "--yes",
            ]
        )
        == 0
    )
    with WraithCore.open(home) as core:
        assert read_state(core.conn)["label"] == "ARMED until you disarm"
        assert main(["--home", str(home), "defense", "disarm"]) == 0
        arm_for(core.conn, seconds=3600, no_expiry=False, reason="test", now=START)
        assert read_state(core.conn, now=START)["state"] == "armed"
        later = read_state(core.conn, now=START + timedelta(hours=1, seconds=1))
        assert later["state"] == "disarmed"
        assert later["reason"] == "expired"
        assert verify_chain(core.conn)[0] is True
    assert any(
        action == "defense.state" and '"reason": "expired"' in detail and '"old": "armed"' in detail
        for action, detail in _events(home)
    )
    assert parse_duration("2h") == 7200


def test_disarmed_runs_nothing_and_dryrun_records_only(home, tmp_path):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:holdfile")
    assert main(["--home", str(home), "respond", "auto", "enable", "holdfile"]) == 0
    source = tmp_path / "Downloads"
    source.mkdir()
    flagged = source / "notes.txt"
    flagged.write_text("keep\n", encoding="utf-8")
    with WraithCore.open(home) as core:
        finding_id = _finding(
            core,
            source="startup",
            title="startup added",
            evidence=f"key: {flagged} | change: added | current: {flagged}",
        )
        assert respond_to_new_findings(core, since_id=finding_id - 1, admin=True) == []
    assert flagged.is_file()
    with WraithCore.open(home) as core:
        assert core.conn.execute("SELECT COUNT(*) AS n FROM action_runs").fetchone()["n"] == 0
        assert main(["--home", str(home), "defense", "dryrun"]) == 0
        respond_to_new_findings(core, since_id=finding_id - 1, admin=True)
        row = core.conn.execute(
            "SELECT status, summary FROM action_runs"
        ).fetchone()
    assert flagged.read_text(encoding="utf-8") == "keep\n"
    assert row["status"] == "dry_run"
    assert "would have run holdfile" in row["summary"]
    assert any(action == "defense.dryrun" and '"result": "would_run"' in detail for action, detail in _events(home))


def test_armed_gates_and_refusal_and_manual_actions(home, tmp_path, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    calls = []

    def runner(argv):
        calls.append(list(argv))
        if "show" in argv:
            return 0, _interface_text(), ""
        return 0, "Ok.\n", ""

    monkeypatch.setattr("wraith.actions.offline.run_argv", runner)
    decoy_evidence = "path: /tmp/canary.txt | change: changed"
    with WraithCore.open(home) as core:
        first = _finding(core, source="decoys", title="decoy changed", evidence=decoy_evidence)
        second = _finding(core, source="decoys", title="decoy changed again", evidence=decoy_evidence)
        assert main(["--home", str(home), "defense", "arm", "--for", "2h", "--yes"]) == 0
        respond_to_new_findings(core, since_id=0, admin=True)
        skipped = core.conn.execute(
            "SELECT summary FROM action_runs WHERE status = 'skipped'"
        ).fetchall()
    assert calls == []
    assert skipped
    assert any("not granted" in row["summary"] for row in skipped)

    assert main(["--home", str(home), "respond", "auto", "enable", "offline"]) == 1
    assert main(
        ["--home", str(home), "respond", "auto", "enable", "offline", "--i-understand"]
    ) == 0
    _grant(home, "action:offline")
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        respond_to_new_findings(core, since_id=first - 1, admin=True)
        statuses = [
            row["status"]
            for row in core.conn.execute("SELECT status FROM action_runs ORDER BY id")
        ]
        high = core.conn.execute(
            "SELECT severity, title FROM findings WHERE title LIKE 'automatic action ran:%'"
        ).fetchone()
    assert "done" in statuses
    assert "skipped" in statuses
    assert high["severity"] == "high"
    assert calls
    assert any("rate_limit" in detail for action, detail in _events(home) if action == "action.refused")

    blocked = tmp_path / "Windows" / "System32" / "notes.txt"
    blocked.parent.mkdir(parents=True)
    blocked.write_text("stay\n", encoding="utf-8")
    _grant(home, "action:holdfile")
    assert main(["--home", str(home), "respond", "auto", "enable", "holdfile"]) == 0
    cfg = load_config(home / "config.json")
    cfg.defense_rules = (
        {
            "name": "system-file",
            "source": "startup",
            "severity": "high",
            "change": "added",
            "path_in": ["system32"],
            "action": "holdfile",
        },
    )
    save_config(home / "config.json", cfg)
    with WraithCore.open(home) as core:
        finding_id = _finding(
            core,
            source="startup",
            title="startup added",
            evidence=f"current: {blocked} | change: added",
        )
        respond_to_new_findings(core, since_id=finding_id - 1, admin=True)
    assert blocked.is_file()

    manual = tmp_path / "mine.txt"
    manual.write_text("manual\n", encoding="utf-8")
    with WraithCore.open(home) as core:
        assert read_state(core.conn)["state"] == "armed"
        message = perform(
            core,
            "holdfile",
            finding_id=None,
            path=manual,
            holding=tmp_path / "holding",
            automatic=False,
        )
    assert "Undo token" in message
    assert not manual.exists()
    assert main(["--home", str(home), "defense", "disarm"]) == 0
    other = tmp_path / "other.txt"
    other.write_text("other\n", encoding="utf-8")
    with WraithCore.open(home) as core:
        assert read_state(core.conn)["state"] == "disarmed"
        perform(
            core,
            "holdfile",
            finding_id=None,
            path=other,
            holding=tmp_path / "holding",
            automatic=False,
        )
    assert not other.exists()


def test_policy_validation_rejects_unknown_actions_and_bad_parameters():
    with pytest.raises(WraithError, match="known action"):
        validate_policy(
            [
                {
                    "name": "bad",
                    "source": "decoys",
                    "severity": "high",
                    "match": "decoy changed",
                    "action": "delete",
                }
            ]
        )
    with pytest.raises(WraithError, match="list"):
        validate_policy(
            [
                {
                    "name": "bad-path",
                    "source": "startup",
                    "severity": "high",
                    "action": "holdfile",
                    "path_in": "downloads",
                }
            ]
        )
    rules = validate_policy(
        [
            {
                "name": "decoy-changed",
                "source": "decoys",
                "severity": "high",
                "match": "decoy changed",
                "action": "offline",
            }
        ]
    )
    matched = match_policy(
        rules,
        [
            {
                "id": 1,
                "source": "decoys",
                "severity": "high",
                "title": "decoy changed",
                "evidence": "change: changed",
            }
        ],
    )
    assert matched[0]["rule"]["action"] == "offline"
    assert matched[0]["target"]["ready"] is True
