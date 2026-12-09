"""Integrity manifest, audit schedule, and monitor health. OS calls are not used."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from wraith.actions.arming import set_state
from wraith.actions.respond import respond_to_new_findings
from wraith.cli import main
from wraith.core.lifecycle import WraithCore
from wraith.dashboard.view import collect_view
from wraith.db.audit import append_event
from wraith.db.records import add_finding
from wraith.errors import WraithError
from wraith.monitor import integrity as integrity_mod
from wraith.monitor.integrity import build_manifest, run_check, verify_manifest


def _package(tmp_path: Path) -> Path:
    root = tmp_path / "pkg"
    root.mkdir(exist_ok=True)
    (root / "cli.py").write_text("print(1)\n", encoding="utf-8")
    nested = root / "monitor"
    nested.mkdir(exist_ok=True)
    (nested / "loop.py").write_text("x = 1\n", encoding="utf-8")
    return root


def _events(home: Path):
    with WraithCore.open(home) as core:
        return [
            (row["action"], row["detail"])
            for row in core.conn.execute("SELECT action, detail FROM events ORDER BY id")
        ]


def test_manifest_reports_changed_missing_and_new_files(home, tmp_path, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    root = _package(tmp_path)
    monkeypatch.setattr(integrity_mod, "package_root", lambda: root)
    assert main(["--home", str(home), "integrity", "build"]) == 0
    key = (home / "integrity.key").read_bytes()
    manifest = (home / "integrity-manifest.json").read_bytes()
    assert key not in manifest
    report = verify_manifest(home, package=root)
    assert report["ok"] is True
    assert report["message"].startswith("integrity: matches")

    (root / "cli.py").write_text("print(2)\n", encoding="utf-8")
    (root / "monitor" / "loop.py").unlink()
    (root / "extra.py").write_text("y = 1\n", encoding="utf-8")
    changed = verify_manifest(home, package=root)
    assert "package/cli.py" in changed["changed"]
    assert "package/monitor/loop.py" in changed["missing"]
    assert "package/extra.py" in changed["new"]
    assert main(["--home", str(home), "integrity", "verify"]) == 1


def test_tampered_manifest_is_rejected(home, tmp_path, capsys):
    assert main(["--home", str(home), "init"]) == 0
    root = _package(tmp_path)
    build_manifest(home, package=root, conn=None)
    path = home / "integrity-manifest.json"
    body = json.loads(path.read_text(encoding="utf-8"))
    body["hmac"] = "0" * 64
    path.write_text(json.dumps(body), encoding="utf-8")
    report = verify_manifest(home, package=root)
    assert report["ok"] is False
    assert report["signature_ok"] is False
    assert report["changed"] == []
    assert "signature does not match" in report["message"]
    key = (home / "integrity.key").read_bytes()
    captured = capsys.readouterr()
    assert key.hex() not in captured.out
    assert key.hex() not in captured.err
    assert key.hex() not in report["message"]


def test_after_upgrade_records_why(home, tmp_path):
    assert main(["--home", str(home), "init"]) == 0
    root = _package(tmp_path)
    with WraithCore.open(home) as core:
        build_manifest(home, package=root, after_upgrade=True, conn=core.conn)
    matched = [
        detail
        for action, detail in _events(home)
        if action == "integrity.build" and "after-upgrade" in detail and "pip install -e ." in detail
    ]
    assert matched
    assert (home / "integrity.key").read_bytes().hex() not in matched[0]


def test_init_tells_you_to_build_the_manifest(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    assert "wraith integrity build" in capsys.readouterr().out


def test_audit_schedule_is_incremental_until_a_day_passes(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    calls = {"full": 0}
    real = integrity_mod.verify_chain

    def wrapped(conn):
        calls["full"] += 1
        return real(conn)

    moment = {"now": datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)}
    monkeypatch.setattr(integrity_mod, "verify_chain", wrapped)
    monkeypatch.setattr(integrity_mod, "clock", lambda: moment["now"])
    with WraithCore.open(home) as core:
        first = run_check(core.conn, home=home, every_cycles=1, package=_package(home))
        assert first["data"]["audit"] == "full"
        assert calls["full"] == 1
        append_event(core.conn, actor="owner", action="integrity.note", detail="later")
        moment["now"] = moment["now"] + timedelta(hours=1)
        second = run_check(core.conn, home=home, every_cycles=1, package=_package(home))
        assert second["data"]["audit"] == "incremental"
        assert calls["full"] == 1
        moment["now"] = moment["now"] + timedelta(days=2)
        third = run_check(core.conn, home=home, every_cycles=1, package=_package(home))
        assert third["data"]["audit"] == "full"
        assert calls["full"] == 2


def test_quick_check_failure_is_a_high_finding(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    monkeypatch.setattr(
        integrity_mod, "quick_check", lambda _conn: "database disk image is malformed"
    )
    with WraithCore.open(home) as core:
        result = run_check(core.conn, home=home, every_cycles=1, package=_package(home))
    found = [item for item in result["findings"] if item["title"] == "integrity database check failed"]
    assert found
    assert found[0]["severity"] == "high"
    assert "malformed" in found[0]["evidence"]


def test_arm_state_outside_wraith_is_a_high_finding(home):
    assert main(["--home", str(home), "init"]) == 0
    with WraithCore.open(home) as core:
        core.conn.execute(
            """
            INSERT INTO defense_state (id, state, armed_until, reason, updated_at)
            VALUES (1, 'armed', '', 'outside', '2026-01-01T00:00:00Z')
            """
        )
        core.conn.commit()
        result = run_check(core.conn, home=home, every_cycles=1, package=_package(home))
        titles = [item["title"] for item in result["findings"]]
        assert "integrity arm state changed outside WRAITH" in titles
        set_state(core.conn, "disarmed", reason="owner")
        again = run_check(core.conn, home=home, every_cycles=1, package=_package(home))
    assert "integrity arm state changed outside WRAITH" not in [item["title"] for item in again["findings"]]


def test_integrity_is_off_without_a_grant_and_stays_a_suggestion(home):
    assert main(["--home", str(home), "init"]) == 0
    with WraithCore.open(home) as core:
        with pytest.raises(WraithError, match="missing permission"):
            core.run_module("integrity")
        assert core.conn.execute(
            "SELECT COUNT(*) AS n FROM findings WHERE source_module = 'integrity'"
        ).fetchone()["n"] == 0
        finding_id = add_finding(
            core.conn,
            title="integrity file changed",
            severity="high",
            disposition="verified",
            evidence="path: package/cli.py | change: changed",
            source_module="integrity",
            actor="test",
        )
    assert main(["--home", str(home), "defense", "arm", "--for", "2h", "--yes"]) == 0
    with WraithCore.open(home) as core:
        respond_to_new_findings(core, since_id=finding_id - 1, admin=True)
        row = core.conn.execute(
            "SELECT status, summary FROM action_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        lockdowns = core.conn.execute("SELECT COUNT(*) AS n FROM lockdowns").fetchone()["n"]
    assert row["status"] == "skipped"
    assert "suggestion only" in row["summary"]
    assert lockdowns == 0


def test_monitor_health_warning(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    old = (datetime.now(timezone.utc) - timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with WraithCore.open(home) as core:
        core.conn.execute(
            """
            INSERT INTO module_runs (module_name, started_at, finished_at, status, detail)
            VALUES ('files', ?, ?, 'ok', '')
            """,
            (old, old),
        )
        core.conn.commit()
        assert collect_view(core)["monitor_stale"] is True
    assert main(["--home", str(home), "status"]) == 0
    assert "has not finished a cycle" in capsys.readouterr().out
    fresh = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with WraithCore.open(home) as core:
        core.conn.execute(
            "UPDATE module_runs SET finished_at = ? WHERE module_name = 'files'",
            (fresh,),
        )
        core.conn.commit()
        assert collect_view(core)["monitor_stale"] is False
