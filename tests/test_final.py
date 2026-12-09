"""Final wiring: policy defaults, overview, and two armed paths. OS commands are mocked."""

import hashlib
import json
from pathlib import Path

import pytest

from wraith.actions.arming import read_state
from wraith.actions.firewall import check_address
from wraith.actions.policy import DEFAULT_RULES
from wraith.actions.refuse import ActionRefused
from wraith.actions.respond import _firewall_skip, respond_to_new_findings
from wraith.cli import main
from wraith.config import load_config, save_config
from wraith.core.lifecycle import WraithCore
from wraith.dashboard.view import collect_view
from wraith.db.records import add_finding
from wraith.errors import WraithError
from wraith.actions.closeprogram import ProcessInfo

HEADER = "Admin State    State          Type             Interface Name"
CREATED = "2020-01-01T00:00:00Z"


def _interface() -> str:
    name_at = HEADER.index("Interface Name")
    state_at = HEADER.index("State", HEADER.index("Admin State") + len("Admin State"))
    pad = [" "] * name_at
    for offset, char in enumerate("Connected"):
        pad[state_at + offset] = char
    return "\n".join([HEADER, "-" * len(HEADER), "".join(pad) + "Ethernet"])


def _grant(home: Path, *permissions: str) -> None:
    for permission in permissions:
        assert main(["--home", str(home), "module", "grant", "actions", permission]) == 0


def test_policy_defaults_stay_disarmed_and_suggestion_only(home):
    assert main(["--home", str(home), "init"]) == 0
    with WraithCore.open(home) as core:
        assert read_state(core.conn)["state"] == "disarmed"
    by_name = {rule["name"]: rule for rule in DEFAULT_RULES}
    assert by_name["connection-listener"]["auto"] is False
    assert by_name["integrity-suggest"]["auto"] is False
    assert by_name["decoy-lockdown"]["action"] == "lockdown"
    assert by_name["decoy-lockdown"].get("auto") is not False
    assert all(rule.get("allow_private") is not True for rule in DEFAULT_RULES)
    assert _firewall_skip({"auto": True}, {"remote_ip": "192.168.1.20"}) == "private network"
    with pytest.raises(ActionRefused, match="gateway"):
        check_address("203.0.113.1", gateway="203.0.113.1", force=False)
    assert main(["--home", str(home), "respond", "auto", "enable", "offline"]) == 1
    assert main(["--home", str(home), "respond", "auto", "enable", "closeprogram"]) == 1


def test_overview_and_recommended_setup_do_not_change_grants(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    before = (home / "config.json").read_bytes()
    capsys.readouterr()
    assert main(["--home", str(home), "setup", "recommended"]) == 0
    text = capsys.readouterr().out
    assert "wraith module grant files host:files" in text
    assert "wraith module grant integrity host:integrity" in text
    assert "wraith module grant actions action:offline" in text
    assert "wraith defense dryrun" in text
    assert "wraith defense arm --for 2h" in text
    assert "--i-understand" in text
    assert (home / "config.json").read_bytes() == before
    assert main(["--home", str(home), "defense", "overview"]) == 0
    overview = capsys.readouterr().out
    assert "defense: DISARMED" in overview
    assert "connection-listener: suggestion only" in overview
    assert "integrity-suggest: suggestion only" in overview
    assert "decoy-lockdown: can auto-run lockdown" in overview
    assert "--i-understand" in overview
    assert "lockdown: inactive" in overview
    assert "integrity: manifest missing" in overview
    assert "self-check: none" in overview
    with WraithCore.open(home) as core:
        assert "defense: DISARMED" in collect_view(core)["overview"]


def test_decoy_dryrun_plan_and_armed_lockdown_restore(home, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    calls = []

    def offline(argv):
        calls.append(list(argv))
        if argv[:4] == ["netsh", "interface", "show", "interface"]:
            return 0, _interface(), ""
        return 0, "Ok.\n", ""

    monkeypatch.setattr("wraith.actions.offline.run_argv", offline)
    monkeypatch.setattr("wraith.actions.runner.is_user_admin", lambda: True)
    cfg = load_config(home / "config.json")
    cfg.connection_block_remote = ("203.0.113.50",)
    save_config(home / "config.json", cfg)
    with WraithCore.open(home) as core:
        add_finding(
            core.conn,
            title="process from a temp folder",
            severity="high",
            disposition="verified",
            evidence="pid: 4242 | exe: C:/Temp/tool.exe | created: 2020-01-01T00:00:00Z | rule: temp",
            source_module="processes",
            actor="test",
        )
        add_finding(
            core.conn,
            title="decoy changed",
            severity="high",
            disposition="verified",
            evidence="path: /tmp/canary.txt | change: changed",
            source_module="decoys",
            actor="test",
        )
    assert main(["--home", str(home), "defense", "dryrun"]) == 0
    with WraithCore.open(home) as core:
        respond_to_new_findings(core, since_id=0, admin=True)
        blob = "\n".join(
            row["summary"]
            for row in core.conn.execute(
                "SELECT summary FROM action_runs WHERE action_name = 'lockdown' AND status = 'dry_run'"
            )
        )
    assert "would have closed" in blob
    assert "C:/Temp/tool.exe" in blob
    assert "would have blocked 203.0.113.50" in blob
    assert "would have turned network adapters off" in blob
    assert calls == []

    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM findings")
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        add_finding(
            core.conn,
            title="decoy changed",
            severity="high",
            disposition="verified",
            evidence="path: /tmp/canary.txt | change: changed",
            source_module="decoys",
            actor="test",
        )
    _grant(home, "action:offline")
    assert main(
        ["--home", str(home), "respond", "auto", "enable", "offline", "--i-understand"]
    ) == 0
    assert main(["--home", str(home), "defense", "arm", "--for", "2h", "--yes"]) == 0
    with WraithCore.open(home) as core:
        respond_to_new_findings(core, since_id=0, admin=True)
        active = core.conn.execute(
            "SELECT status FROM lockdowns ORDER BY id DESC LIMIT 1"
        ).fetchone()["status"]
    assert active == "active"
    assert any("admin=disabled" in argv for argv in calls)
    capsys.readouterr()
    calls.clear()
    assert main(["--home", str(home), "lockdown", "restore"]) == 0
    assert any("admin=enabled" in argv and "name=Ethernet" in argv for argv in calls)
    assert "restored" in capsys.readouterr().out
    calls.clear()
    assert main(["--home", str(home), "lockdown", "restore"]) == 0
    assert calls == []
    assert "not active" in capsys.readouterr().out


def test_armed_process_and_connection_run_close_hold_then_block(home, tmp_path, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    target = tmp_path / "tool.exe"
    target.write_bytes(b"tool")
    digest = hashlib.sha256(b"tool").hexdigest()
    calls = []
    live = {
        4321: ProcessInfo(
            pid=4321,
            exe=str(target),
            created=CREATED,
            name="tool.exe",
            username="OPERATOR",
        )
    }

    def close_runner(argv):
        calls.append(list(argv))
        if argv and argv[0] == "taskkill":
            live.pop(int(argv[2]), None)
        return 0, "ok\n", ""

    def firewall_runner(argv):
        calls.append(list(argv))
        return 0, "Ok.\n", ""

    monkeypatch.setattr("wraith.actions.closeprogram.run_argv", close_runner)
    monkeypatch.setattr("wraith.actions.firewall.run_argv", firewall_runner)
    monkeypatch.setattr("wraith.actions.holdfile.holding_dir", lambda: tmp_path / "holding")
    _grant(home, "action:closeprogram", "action:holdfile", "action:firewallrule")
    assert main(
        ["--home", str(home), "respond", "auto", "enable", "closeprogram", "--i-understand"]
    ) == 0
    assert main(["--home", str(home), "respond", "auto", "enable", "holdfile"]) == 0
    assert main(["--home", str(home), "respond", "auto", "enable", "firewallrule"]) == 0
    assert main(["--home", str(home), "defense", "arm", "--for", "2h", "--yes"]) == 0
    evidence = (
        f"pid: 4321 | exe: {target} | created: {CREATED} | sha256: {digest} | "
        f"rule: temp-or-downloads | path: {target}"
    )
    with WraithCore.open(home) as core:
        add_finding(
            core.conn,
            title="process temp-or-downloads+unsigned-user: tool.exe",
            severity="high",
            disposition="verified",
            evidence=evidence,
            source_module="processes",
            actor="test",
        )
        add_finding(
            core.conn,
            title="flagged program connection",
            severity="high",
            disposition="verified",
            evidence=f"program: {target} | remote: 203.0.113.50 | rule: flagged-program",
            source_module="connections",
            actor="test",
        )
        respond_to_new_findings(
            core, since_id=0, admin=True, lookup=lambda pid: live.get(pid), current_user="OPERATOR"
        )
        names = [
            row["action_name"]
            for row in core.conn.execute(
                "SELECT action_name, status FROM action_runs ORDER BY id"
            )
            if row["status"] == "done"
        ]
    assert names[:3] == ["closeprogram", "holdfile", "firewallrule"]
    assert not target.exists()
    kinds = []
    for argv in calls:
        if argv[:1] == ["taskkill"]:
            kinds.append("close")
            assert "/F" not in argv
        elif "firewall" in argv and "add" in argv:
            kinds.append("block")
    assert kinds == ["close", "block"]
