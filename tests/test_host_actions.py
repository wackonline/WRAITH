"""Firewall, close-program, and offline actions. Commands are mocked."""

import json
import sys
from pathlib import Path

import pytest

from wraith.actions.closeprogram import (
    ProcessInfo,
    default_lookup,
    taskkill_argv,
)
from wraith.actions.firewall import (
    add_rule_argv,
    check_address,
    delete_rule_argv,
    wraith_rule_names,
)
from wraith.actions.offline import parse_interfaces, set_interface_argv
from wraith.actions.refuse import ActionRefused
from wraith.actions.runner import perform, undo
from wraith.cli import main
from wraith.config import Config, load_config
from wraith.core.lifecycle import WraithCore
from wraith.errors import WraithError

HEADER = "Admin State    State          Type             Interface Name"
EXE = r"C:\Tools\demo.exe"
CREATED = "2026-01-01T00:00:00Z"


def _grant(home: Path, *permissions: str) -> None:
    for permission in permissions:
        assert main(["--home", str(home), "module", "grant", "actions", permission]) == 0


def _events(home: Path) -> list[tuple[str, str]]:
    with WraithCore.open(home) as core:
        rows = core.conn.execute(
            "SELECT action, detail FROM events ORDER BY id"
        ).fetchall()
    return [(row["action"], row["detail"]) for row in rows]


def _interface_text(rows: list[tuple[str, str]]) -> str:
    name_at = HEADER.index("Interface Name")
    state_at = HEADER.index("State", HEADER.index("Admin State") + len("Admin State"))
    lines = [HEADER, "-" * len(HEADER)]
    for state, name in rows:
        pad = [" "] * name_at
        for offset, char in enumerate(state):
            pad[state_at + offset] = char
        lines.append("".join(pad) + name)
    return "\n".join(lines)


def _program(pid: int = 4321, **kwargs) -> ProcessInfo:
    values = {
        "pid": pid,
        "exe": EXE,
        "created": CREATED,
        "name": "demo.exe",
        "elevated": False,
        "username": "OPERATOR",
    }
    values.update(kwargs)
    return ProcessInfo(**values)


def test_firewall_command_lines_and_wraith_names():
    argv = add_rule_argv("WRAITH-abcd1234", remote_ip="203.0.113.10")
    assert argv == [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=WRAITH-abcd1234",
        "dir=out",
        "action=block",
        "remoteip=203.0.113.10",
        "enable=yes",
    ]
    program = add_rule_argv("WRAITH-abcd1234", program=r"C:\Tools\demo.exe")
    assert program[program.index("action=block") + 1] == r"program=C:\Tools\demo.exe"
    assert delete_rule_argv("WRAITH-abcd1234") == [
        "netsh",
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        "name=WRAITH-abcd1234",
    ]
    with pytest.raises(ActionRefused, match="own rules"):
        delete_rule_argv("Core Networking")
    listed = wraith_rule_names(
        "Rule Name:                            Core Networking\n"
        "Rule Name:                            WRAITH-abcd1234\n"
        "Rule Name:                            File and Printer Sharing\n"
    )
    assert listed == ["WRAITH-abcd1234"]


def test_firewall_refuses_loopback_unspecified_broadcast_and_gateway(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:firewallrule")
    calls = []

    def runner(argv):
        calls.append(list(argv))
        return 0, "Ok.\n", ""

    monkeypatch.setattr("wraith.actions.firewall.run_argv", runner)
    refused = [
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "::",
        "255.255.255.255",
        "192.168.1.255",
    ]
    for address in refused:
        with WraithCore.open(home) as core:
            with pytest.raises(ActionRefused, match="Nothing was changed"):
                perform(
                    core,
                    "firewallrule",
                    finding_id=3,
                    remote_ip=address,
                    gateway="192.168.1.1",
                    admin=True,
                )
    with WraithCore.open(home) as core:
        with pytest.raises(ActionRefused, match="default gateway"):
            perform(
                core,
                "firewallrule",
                finding_id=3,
                remote_ip="192.168.1.1",
                gateway="192.168.1.1",
                admin=True,
            )
        message = perform(
            core,
            "firewallrule",
            finding_id=3,
            remote_ip="192.168.1.1",
            gateway="192.168.1.1",
            force=True,
            admin=True,
        )
    assert len(calls) == 1
    assert "Undo token" in message
    assert calls[0][:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]
    assert calls[0][5].startswith("name=WRAITH-")
    assert "remoteip=192.168.1.1" in calls[0]
    assert any(
        action == "action.refused" and '"finding_id": 3' in detail
        for action, detail in _events(home)
    )
    assert any(action == "action.run" and '"finding_id": 3' in detail for action, detail in _events(home))


def test_check_address_normalizes():
    assert check_address("203.0.113.10", gateway="192.168.1.1") == "203.0.113.10"
    with pytest.raises(ActionRefused, match="loopback"):
        check_address("127.0.0.1")


def test_firewall_round_trip_uses_only_wraith_rule_names(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:firewallrule")
    calls = []

    def runner(argv):
        calls.append(list(argv))
        return 0, "Ok.\n", ""

    monkeypatch.setattr("wraith.actions.firewall.run_argv", runner)
    with WraithCore.open(home) as core:
        message = perform(
            core,
            "firewallrule",
            finding_id=8,
            program=r"C:\Tools\demo.exe",
            admin=True,
        )
        run_id = int(core.conn.execute("SELECT id FROM action_runs").fetchone()["id"])
        undone = undo(core, run_id, admin=True)
    assert "Undo token" in message
    assert calls[0][:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]
    assert calls[0][5].startswith("name=WRAITH-")
    assert r"program=C:\Tools\demo.exe" in calls[0]
    assert "dir=out" in calls[0]
    assert "action=block" in calls[0]
    assert "enable=yes" in calls[0]
    assert calls[1][:5] == ["netsh", "advfirewall", "firewall", "delete", "rule"]
    assert calls[1][5] == calls[0][5]
    assert "WRAITH-" in undone


def test_close_matches_pid_and_refuses_reuse_protected_and_wraith(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:closeprogram")
    calls = []

    def runner(argv):
        calls.append(list(argv))
        return 0, "SUCCESS\n", ""

    monkeypatch.setattr("wraith.actions.closeprogram.run_argv", runner)
    state = {"live": _program()}

    def lookup(pid):
        return state["live"] if pid == 4321 else None

    with WraithCore.open(home) as core:
        state["live"] = _program(created="1999-01-01T00:00:00Z")
        with pytest.raises(ActionRefused, match="different program"):
            perform(
                core,
                "closeprogram",
                finding_id=5,
                pid=4321,
                exe=EXE,
                created=CREATED,
                lookup=lookup,
                current_user="OPERATOR",
                own_pid=1,
                admin=True,
            )
        state["live"] = _program(exe=r"C:\Windows\System32\svchost.exe", name="svchost.exe")
        with pytest.raises(ActionRefused, match="core Windows process"):
            perform(
                core,
                "closeprogram",
                finding_id=5,
                pid=4321,
                exe=r"C:\Windows\System32\svchost.exe",
                created=CREATED,
                lookup=lookup,
                current_user="OPERATOR",
                own_pid=1,
                admin=True,
            )
        state["live"] = _program(exe=r"C:\Users\<you>\WRAITH\wraith\.venv\Scripts\python.exe", name="python.exe")
        with pytest.raises(ActionRefused, match="WRAITH"):
            perform(
                core,
                "closeprogram",
                finding_id=5,
                pid=4321,
                exe=r"C:\Users\<you>\WRAITH\wraith\.venv\Scripts\python.exe",
                created=CREATED,
                lookup=lookup,
                current_user="OPERATOR",
                own_pid=1,
                admin=True,
            )
    assert calls == []
    assert any(
        action == "action.refused" and "pid_reused" in detail and '"finding_id": 5' in detail
        for action, detail in _events(home)
    )

    seen = {"n": 0}

    def closing_lookup(pid):
        seen["n"] += 1
        if seen["n"] == 1:
            return _program()
        return None

    with WraithCore.open(home) as core:
        message = perform(
            core,
            "closeprogram",
            finding_id=5,
            pid=4321,
            exe=EXE,
            created=CREATED,
            lookup=closing_lookup,
            current_user="OPERATOR",
            own_pid=1,
            admin=False,
        )
    assert calls == [taskkill_argv(4321, force=False)]
    assert "cannot be undone" in message
    assert "still running" not in message


def test_close_offers_force_and_explains_admin(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:closeprogram")
    calls = []

    def runner(argv):
        calls.append(list(argv))
        return 1, "", "still"

    monkeypatch.setattr("wraith.actions.closeprogram.run_argv", runner)

    def lookup(_pid):
        return _program(elevated=True)

    with WraithCore.open(home) as core:
        with pytest.raises(ActionRefused, match="Relaunch as admin"):
            perform(
                core,
                "closeprogram",
                finding_id=6,
                pid=4321,
                exe=EXE,
                created=CREATED,
                lookup=lookup,
                current_user="OPERATOR",
                own_pid=1,
                admin=False,
            )
    assert calls == []

    def other_user(_pid):
        return _program(username=r"OTHER\OPERATOR")

    with WraithCore.open(home) as core:
        with pytest.raises(ActionRefused, match="as OTHER"):
            perform(
                core,
                "closeprogram",
                finding_id=6,
                pid=4321,
                exe=EXE,
                created=CREATED,
                lookup=other_user,
                current_user="OPERATOR",
                own_pid=1,
                admin=False,
            )

    def still(_pid):
        return _program(elevated=False)

    with WraithCore.open(home) as core:
        message = perform(
            core,
            "closeprogram",
            finding_id=6,
            pid=4321,
            exe=EXE,
            created=CREATED,
            lookup=still,
            current_user="OPERATOR",
            own_pid=1,
            admin=True,
        )
    assert "still running" in message
    assert "cannot be undone" in message
    assert calls == [taskkill_argv(4321, force=False)]


def test_forced_close_command(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:closeprogram")
    calls = []
    seen = {"n": 0}

    def runner(argv):
        calls.append(list(argv))
        return 0, "SUCCESS\n", ""

    def lookup(_pid):
        seen["n"] += 1
        if seen["n"] == 1:
            return _program()
        return None

    monkeypatch.setattr("wraith.actions.closeprogram.run_argv", runner)
    with WraithCore.open(home) as core:
        message = perform(
            core,
            "closeprogram",
            finding_id=6,
            pid=4321,
            exe=EXE,
            created=CREATED,
            lookup=lookup,
            current_user="OPERATOR",
            own_pid=1,
            admin=True,
            force=True,
        )
    assert calls == [["taskkill", "/PID", "4321", "/F"]]
    assert "Forced" in message
    assert "cannot be undone" in message


def test_offline_records_only_changed_adapters_and_cli_restores_them(home, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:offline")
    text = _interface_text(
        [("Connected", "Ethernet"), ("Disconnected", "Wi-Fi"), ("Connected", "Tailscale")]
    )
    calls = []

    def runner(argv):
        calls.append(list(argv))
        if argv[:4] == ["netsh", "interface", "show", "interface"]:
            return 0, text, ""
        if argv[4] == "name=Tailscale":
            return 1, "", "failed"
        return 0, "Ok.\n", ""

    monkeypatch.setattr("wraith.actions.offline.run_argv", runner)
    monkeypatch.setattr("wraith.actions.runner.is_user_admin", lambda: True)
    with WraithCore.open(home) as core:
        message = perform(core, "offline", finding_id=11, admin=True)
        row = core.conn.execute("SELECT undo_json, status FROM action_runs").fetchone()
    record = json.loads(row["undo_json"])
    assert record["adapters"] == ["Ethernet"]
    assert "Ethernet" in message
    assert "Tailscale" not in record["adapters"]
    assert ["netsh", "interface", "set", "interface", "name=Ethernet", "admin=disabled"] in calls
    assert ["netsh", "interface", "set", "interface", "name=Wi-Fi", "admin=disabled"] not in calls
    assert set_interface_argv("Ethernet", enabled=False) == [
        "netsh",
        "interface",
        "set",
        "interface",
        "name=Ethernet",
        "admin=disabled",
    ]
    calls.clear()
    assert main(["--home", str(home), "actions", "restore-network"]) == 0
    assert ["netsh", "interface", "set", "interface", "name=Ethernet", "admin=enabled"] in calls
    assert all("Wi-Fi" not in " ".join(argv) for argv in calls)
    assert all("Tailscale" not in " ".join(argv) for argv in calls)
    out = capsys.readouterr().out
    assert "Ethernet" in out
    with WraithCore.open(home) as core:
        status = core.conn.execute("SELECT status FROM action_runs").fetchone()["status"]
    assert status == "undone"
    assert any(action == "action.undo" and '"finding_id": 11' in detail for action, detail in _events(home))
    assert parse_interfaces(text)[0] == ("Connected", "Ethernet")


def test_offline_needs_admin_message(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:offline")
    calls = []
    monkeypatch.setattr(
        "wraith.actions.offline.run_argv",
        lambda argv: calls.append(argv) or (0, "", ""),
    )
    with WraithCore.open(home) as core:
        with pytest.raises(WraithError, match="Relaunch as admin"):
            perform(core, "offline", finding_id=1, admin=False)
    assert calls == []
    assert any("needs_admin" in detail for _action, detail in _events(home))


def test_auto_defaults_and_i_understand_gate(home, monkeypatch):
    cfg = Config.defaults()
    assert cfg.action_auto_holdfile is False
    assert cfg.action_auto_firewallrule is False
    assert cfg.action_auto_closeprogram is False
    assert cfg.action_auto_offline is False
    assert cfg.action_rate_limit_seconds == 300
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "respond", "auto", "enable", "closeprogram"]) == 1
    assert main(["--home", str(home), "respond", "auto", "enable", "offline"]) == 1
    assert load_config(home / "config.json").action_auto_closeprogram is False
    assert load_config(home / "config.json").action_auto_offline is False
    assert main(["--home", str(home), "respond", "auto", "enable", "firewallrule"]) == 0
    assert load_config(home / "config.json").action_auto_firewallrule is True
    assert (
        main(
            ["--home", str(home), "respond", "auto", "enable", "closeprogram", "--i-understand"]
        )
        == 0
    )
    assert load_config(home / "config.json").action_auto_closeprogram is True

    _grant(home, "action:closeprogram")
    calls = []
    monkeypatch.setattr(
        "wraith.actions.closeprogram.run_argv",
        lambda argv: calls.append(list(argv)) or (0, "SUCCESS\n", ""),
    )
    seen = {"n": 0}

    def lookup(_pid):
        seen["n"] += 1
        if seen["n"] == 1:
            return _program()
        return None

    with WraithCore.open(home) as core:
        core.config = load_config(home / "config.json")
        saved = core.config
        from wraith.config import save_config

        save_config(home / "config.json", saved.with_action_auto(closeprogram=False))
    with WraithCore.open(home) as core:
        with pytest.raises(WraithError, match="Nothing was changed"):
            perform(
                core,
                "closeprogram",
                finding_id=7,
                pid=4321,
                exe=EXE,
                created=CREATED,
                lookup=lookup,
                current_user="OPERATOR",
                own_pid=1,
                admin=True,
                automatic=True,
            )
    assert calls == []
    assert (
        main(
            ["--home", str(home), "respond", "auto", "enable", "closeprogram", "--i-understand"]
        )
        == 0
    )
    with WraithCore.open(home) as core:
        first = perform(
            core,
            "closeprogram",
            finding_id=7,
            pid=4321,
            exe=EXE,
            created=CREATED,
            lookup=lookup,
            current_user="OPERATOR",
            own_pid=1,
            admin=True,
            automatic=True,
        )
        with pytest.raises(WraithError, match="rate limit"):
            perform(
                core,
                "closeprogram",
                finding_id=7,
                pid=4321,
                exe=EXE,
                created=CREATED,
                lookup=lookup,
                current_user="OPERATOR",
                own_pid=1,
                admin=True,
                automatic=True,
            )
        finding = core.conn.execute(
            "SELECT severity, title FROM findings ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert "cannot be undone" in first
    assert calls == [["taskkill", "/PID", "4321"]]
    assert finding["severity"] == "high"
    assert "automatic action ran: closeprogram" in finding["title"]
    assert any(action == "action.auto" for action, _detail in _events(home))


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process lookup")
def test_windows_lookup_does_not_close_a_missing_pid():
    assert default_lookup(2_000_000_000) is None


def test_needs_admin_firewall_is_audited(home):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "action:firewallrule")
    with WraithCore.open(home) as core:
        with pytest.raises(WraithError, match="Relaunch as admin"):
            perform(
                core,
                "firewallrule",
                finding_id=4,
                remote_ip="203.0.113.10",
                gateway="192.168.1.1",
                admin=False,
            )
    assert any(
        action == "action.refused" and "needs_admin" in detail and '"finding_id": 4' in detail
        for action, detail in _events(home)
    )
