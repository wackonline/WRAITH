"""Lockdown plan, restore, and the decoy trigger. OS commands are mocked."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from wraith.actions.closeprogram import ProcessInfo
from wraith.actions.lockdown import restore_lockdown, start_lockdown, status_text
from wraith.actions.respond import respond_to_new_findings
from wraith.actions.runner import perform
from wraith.cli import main
from wraith.config import load_config, save_config
from wraith.core.lifecycle import WraithCore
from wraith.db.records import add_finding
from wraith.errors import WraithError

EXE = r"C:\Temp\tool.exe"
CREATED = "2020-01-01T00:00:00Z"
HEADER = "Admin State    State          Type             Interface Name"


def _grant(home: Path, *permissions: str) -> None:
    for permission in permissions:
        assert main(["--home", str(home), "module", "grant", "actions", permission]) == 0


def _interface() -> str:
    name_at = HEADER.index("Interface Name")
    state_at = HEADER.index("State", HEADER.index("Admin State") + len("Admin State"))
    pad = [" "] * name_at
    for offset, char in enumerate("Connected"):
        pad[state_at + offset] = char
    return "\n".join([HEADER, "-" * len(HEADER), "".join(pad) + "Ethernet"])


def _program(pid: int = 4242, exe: str = EXE) -> ProcessInfo:
    return ProcessInfo(
        pid=pid, exe=exe, created=CREATED, name="tool.exe", username="OPERATOR"
    )


def _patch(monkeypatch, calls: list, live: dict) -> None:
    def lookup(pid):
        return live.get(pid)

    def close_runner(argv):
        calls.append(list(argv))
        if argv and argv[0] == "taskkill":
            live.pop(int(argv[2]), None)
        return 0, "ok\n", ""

    def firewall_runner(argv):
        calls.append(list(argv))
        return 0, "Ok.\n", ""

    def offline_runner(argv):
        calls.append(list(argv))
        if argv[:4] == ["netsh", "interface", "show", "interface"]:
            return 0, _interface(), ""
        return 0, "Ok.\n", ""

    monkeypatch.setattr("wraith.actions.closeprogram.run_argv", close_runner)
    monkeypatch.setattr("wraith.actions.firewall.run_argv", firewall_runner)
    monkeypatch.setattr("wraith.actions.offline.run_argv", offline_runner)
    monkeypatch.setattr("wraith.actions.lockdown.is_user_admin", lambda: True)
    monkeypatch.setattr("wraith.actions.runner.is_user_admin", lambda: True)
    monkeypatch.setattr("wraith.actions.closeprogram.default_lookup", lookup)


def _block(home: Path, addresses: tuple[str, ...]) -> None:
    cfg = load_config(home / "config.json")
    cfg.connection_block_remote = addresses
    save_config(home / "config.json", cfg)


def _high(core, *, source: str, title: str, evidence: str) -> int:
    return add_finding(
        core.conn,
        title=title,
        severity="high",
        disposition="verified",
        evidence=evidence,
        source_module=source,
        actor="test",
    )


def _names(calls: list, verb: str) -> list[str]:
    found = []
    for argv in calls:
        if "firewall" in argv and verb in argv:
            for part in argv:
                if part.startswith("name="):
                    found.append(part.split("=", 1)[1])
    return found


def test_plan_order_and_a_failed_close_does_not_stop_the_plan(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:closeprogram", "action:firewallrule", "action:offline")
    _block(home, ("203.0.113.50",))
    calls: list = []
    _patch(monkeypatch, calls, {})

    def reused(pid):
        return ProcessInfo(
            pid=pid,
            exe=r"C:\Windows\notepad.exe",
            created="1999-01-01T00:00:00Z",
            name="notepad.exe",
            username="OPERATOR",
        )

    with WraithCore.open(home) as core:
        _high(
            core,
            source="processes",
            title="process from a temp folder",
            evidence=f"pid: 4242 | exe: {EXE} | created: {CREATED}",
        )
        report = start_lockdown(core, admin=True, lookup=reused, current_user="OPERATOR")
        steps = {
            row["step_name"]: row["status"]
            for row in core.conn.execute(
                "SELECT step_name, status FROM lockdown_steps ORDER BY position"
            )
        }
    assert [step["step_name"] for step in report["steps"]] == ["close", "firewall", "offline"]
    assert steps["close"] == "failed"
    assert "different program" in report["message"]
    assert steps["firewall"] == "done"
    assert steps["offline"] == "done"
    assert not any("/F" in part for argv in calls for part in argv)
    kinds = [
        "taskkill" if argv[0] == "taskkill" else "firewall" if "firewall" in argv else "offline"
        for argv in calls
        if argv[0] in {"taskkill", "netsh"}
    ]
    assert "firewall" in kinds and "offline" in kinds
    assert kinds.index("firewall") < kinds.index("offline")

    calls.clear()
    live = {4242: _program(4242)}
    _patch(monkeypatch, calls, live)
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM findings")
        core.conn.execute("DELETE FROM action_runs")
        core.conn.execute("DELETE FROM lockdown_steps")
        core.conn.execute("DELETE FROM lockdowns")
        core.conn.commit()
        _high(
            core,
            source="connections",
            title="flagged program",
            evidence=f"pid: 4242 | exe: {EXE} | created: {CREATED} | remote: 203.0.113.50",
        )
        report = start_lockdown(
            core, admin=True, lookup=lambda pid: live.get(pid), current_user="OPERATOR"
        )
    assert report["ok"] is True
    sequence = []
    for argv in calls:
        if argv[:2] == ["taskkill", "/PID"]:
            sequence.append("close")
        elif "firewall" in argv and "add" in argv:
            sequence.append("firewall")
        elif argv[:4] == ["netsh", "interface", "set", "interface"] and "admin=disabled" in argv:
            sequence.append("offline")
    assert sequence == ["close", "firewall", "firewall", "offline"]
    assert not any("/F" in part for argv in calls for part in argv)


def test_restore_is_reverse_idempotent_and_removes_only_this_lockdown(home, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:closeprogram", "action:firewallrule", "action:offline")
    _block(home, ("203.0.113.50",))
    calls: list = []
    live = {4242: _program(4242)}
    _patch(monkeypatch, calls, live)
    with WraithCore.open(home) as core:
        perform(
            core,
            "firewallrule",
            finding_id=None,
            program=r"C:\Temp\other.exe",
            admin=True,
            gateway="",
        )
        _high(
            core,
            source="processes",
            title="process from a temp folder",
            evidence=f"pid: 4242 | exe: {EXE} | created: {CREATED}",
        )
        start_lockdown(
            core, admin=True, lookup=lambda pid: live.get(pid), current_user="OPERATOR"
        )
    added = _names(calls, "add")
    assert len(added) == 3
    manual, lockdown_rules = added[0], added[1:]
    calls.clear()
    capsys.readouterr()
    assert main(["--home", str(home), "lockdown", "restore"]) == 0
    restored = capsys.readouterr().out
    assert "tool.exe" in restored
    assert "left closed" in restored
    deleted = _names(calls, "delete")
    assert deleted == list(reversed(lockdown_rules))
    assert manual not in deleted
    enable_at = next(
        index
        for index, argv in enumerate(calls)
        if "admin=enabled" in argv and "name=Ethernet" in argv
    )
    delete_at = next(index for index, argv in enumerate(calls) if "delete" in argv)
    assert enable_at < delete_at
    calls.clear()
    assert main(["--home", str(home), "lockdown", "restore"]) == 0
    assert "not active" in capsys.readouterr().out
    assert _names(calls, "delete") == []
    assert all("admin=enabled" not in argv for argv in calls)
    with WraithCore.open(home) as core:
        _high(
            core,
            source="processes",
            title="process from a temp folder again",
            evidence=f"pid: 4343 | exe: {EXE} | created: {CREATED}",
        )
    calls.clear()
    live[4343] = _program(4343)
    _patch(monkeypatch, calls, live)
    with WraithCore.open(home) as core:
        start_lockdown(
            core, admin=True, lookup=lambda pid: live.get(pid), current_user="OPERATOR"
        )
    second_rules = _names(calls, "add")
    calls.clear()
    assert main(["--home", str(home), "actions", "restore-network"]) == 0
    assert _names(calls, "delete") == list(reversed(second_rules))
    assert manual not in _names(calls, "delete")
    assert main(["--home", str(home), "actions", "restore-network"]) == 0


def test_status_shows_active_lockdown_and_steps(home, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:offline")
    calls: list = []
    _patch(monkeypatch, calls, {})
    assert main(["--home", str(home), "lockdown", "status"]) == 0
    assert "lockdown: inactive" in capsys.readouterr().out
    with WraithCore.open(home) as core:
        start_lockdown(core, admin=True)
        text = status_text(core.conn)
    assert "lockdown: active" in text
    assert "started:" in text
    assert "close:" in text
    assert "firewall:" in text
    assert "offline:" in text
    assert main(["--home", str(home), "lockdown", "status"]) == 0
    output = capsys.readouterr().out
    assert "lockdown: active" in output
    assert "started:" in output
    assert "offline:" in output


def test_decoy_trigger_disarmed_dryrun_armed_and_thirty_minutes(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    calls: list = []
    _patch(monkeypatch, calls, {4242: _program(4242)})
    _block(home, ("203.0.113.50",))
    with WraithCore.open(home) as core:
        changed = _high(
            core,
            source="decoys",
            title="decoy changed",
            evidence="path: /tmp/canary.txt | change: changed",
        )
        _high(
            core,
            source="decoys",
            title="decoy missing or renamed",
            evidence="path: /tmp/canary.txt | change: missing",
        )
        _high(
            core,
            source="processes",
            title="process from a temp folder",
            evidence=f"pid: 4242 | exe: {EXE} | created: {CREATED}",
        )
        assert respond_to_new_findings(core, since_id=0, admin=True) == []
        assert core.conn.execute("SELECT COUNT(*) AS n FROM action_runs").fetchone()["n"] == 0
        assert core.conn.execute("SELECT COUNT(*) AS n FROM lockdowns").fetchone()["n"] == 0
    assert main(["--home", str(home), "defense", "dryrun"]) == 0
    with WraithCore.open(home) as core:
        respond_to_new_findings(core, since_id=0, admin=True)
        summaries = [
            row["summary"]
            for row in core.conn.execute(
                "SELECT summary FROM action_runs WHERE status = 'dry_run'"
            )
        ]
    blob = "\n".join(summaries)
    assert "would have closed" in blob
    assert EXE in blob
    assert "would have blocked 203.0.113.50" in blob
    assert "would have turned network adapters off" in blob
    assert calls == []
    assert main(["--home", str(home), "defense", "arm", "--for", "2h", "--yes"]) == 0
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        respond_to_new_findings(core, since_id=changed - 1, admin=True)
        skipped = core.conn.execute(
            "SELECT summary FROM action_runs WHERE status = 'skipped'"
        ).fetchall()
    assert calls == []
    assert any("not granted" in row["summary"] for row in skipped)
    _grant(home, "action:offline")
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        respond_to_new_findings(core, since_id=changed - 1, admin=True)
        reasons = [
            row["summary"]
            for row in core.conn.execute(
                "SELECT summary FROM action_runs WHERE status = 'skipped'"
            )
        ]
    assert any("--i-understand" in reason for reason in reasons)
    assert calls == []
    assert main(
        ["--home", str(home), "respond", "auto", "enable", "offline", "--i-understand"]
    ) == 0
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        respond_to_new_findings(core, since_id=changed - 1, admin=False)
        admin_row = core.conn.execute(
            "SELECT summary FROM action_runs WHERE status = 'skipped'"
        ).fetchone()["summary"]
        assert core.conn.execute("SELECT COUNT(*) AS n FROM lockdowns").fetchone()["n"] == 0
    assert "Relaunch as admin" in admin_row
    assert "Nothing was changed" in admin_row
    assert calls == []
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        respond_to_new_findings(core, since_id=changed - 1, admin=True)
        finding = core.conn.execute(
            """
            SELECT severity, title, evidence FROM findings
            WHERE title LIKE 'automatic action ran: lockdown %'
            """
        ).fetchone()
        skipped = [
            row["summary"]
            for row in core.conn.execute(
                "SELECT summary FROM action_runs WHERE status = 'skipped'"
            )
        ]
    assert finding["severity"] == "high"
    assert "lockdown:" in finding["evidence"]
    assert any("30 minutes" in summary for summary in skipped)
    assert calls
    with WraithCore.open(home) as core:
        old = (datetime.now(timezone.utc) - timedelta(minutes=31)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        core.conn.execute("UPDATE lockdowns SET started_at = ?", (old,))
        core.conn.commit()
        fresh = _high(
            core,
            source="decoys",
            title="decoy changed",
            evidence="path: /tmp/canary.txt | change: changed",
        )
        before = len(calls)
        respond_to_new_findings(core, since_id=fresh - 1, admin=True)
        count = core.conn.execute(
            "SELECT COUNT(*) AS n FROM lockdowns WHERE automatic = 1"
        ).fetchone()["n"]
    assert count == 2
    assert len(calls) > before


def test_cli_requires_confirmation_and_admin(home, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    monkeypatch.setattr("wraith.actions.lockdown.is_user_admin", lambda: True)
    assert main(["--home", str(home), "lockdown", "start"]) == 1
    assert "Type LOCKDOWN" in capsys.readouterr().err
    with WraithCore.open(home) as core:
        assert core.conn.execute("SELECT COUNT(*) AS n FROM lockdowns").fetchone()["n"] == 0
    monkeypatch.setattr("wraith.actions.lockdown.is_user_admin", lambda: False)
    assert main(["--home", str(home), "lockdown", "start", "--yes"]) == 1
    err = capsys.readouterr().err
    assert "Relaunch as admin" in err
    assert "Nothing was changed" in err
    with WraithCore.open(home) as core:
        assert core.conn.execute("SELECT COUNT(*) AS n FROM lockdowns").fetchone()["n"] == 0


def test_confirm_rejects_the_wrong_phrase():
    from wraith.actions.lockdown import confirm_lockdown

    confirm_lockdown("LOCKDOWN", yes=False)
    confirm_lockdown(None, yes=True)
    try:
        confirm_lockdown("nope", yes=False)
    except WraithError as exc:
        assert "Nothing was changed" in str(exc)
    else:
        raise AssertionError("expected a refusal")
