"""Connection findings and firewall policy. OS commands are mocked."""

import json
from pathlib import Path

from wraith.actions.firewall import add_rule_argv
from wraith.actions.respond import respond_to_new_findings
from wraith.cli import main
from wraith.core.lifecycle import WraithCore
from wraith.db.records import add_finding
from wraith.monitor.connections import (
    build_report,
    is_ignored,
    is_private_lan,
    parse_netstat,
    parse_powershell,
)

PS = {
    "processes": [
        {"ProcessId": 40, "ExecutablePath": r"C:\Temp\tool.exe", "CreationDate": "2026-06-01T12:00:00Z"},
        {"ProcessId": 41, "ExecutablePath": r"C:\Program Files\app.exe", "CreationDate": "2026-06-01T12:00:00Z"},
    ],
    "tcp": [
        {
            "LocalAddress": "192.168.1.5",
            "LocalPort": 50000,
            "RemoteAddress": "203.0.113.9",
            "RemotePort": 443,
            "State": "Established",
            "OwningProcess": 40,
        },
        {
            "LocalAddress": "::1",
            "LocalPort": 135,
            "RemoteAddress": "::",
            "RemotePort": 0,
            "State": "Listen",
            "OwningProcess": 4,
        },
        {
            "LocalAddress": "fe80::1",
            "LocalPort": 50001,
            "RemoteAddress": "fe80::2",
            "RemotePort": 443,
            "State": "Established",
            "OwningProcess": 40,
        },
    ],
    "udp": [
        {"LocalAddress": "0.0.0.0", "LocalPort": 53, "OwningProcess": 41},
    ],
}

NETSTAT = """
TCP    192.168.1.5:50000    203.0.113.9:443    ESTABLISHED    40
TCP    [::1]:135            [::]:0             LISTENING       4
TCP    [fe80::1%3]:50001    [fe80::2%3]:443    ESTABLISHED     40
TCP    0.0.0.0:4444         0.0.0.0:0          LISTENING
UDP    0.0.0.0:53           *:*                                41
"""


def _grant(home: Path, *permissions: str) -> None:
    for permission in permissions:
        assert main(["--home", str(home), "module", "grant", "actions", permission]) == 0


def test_parse_powershell_and_netstat_keep_ipv6_and_missing_pids():
    rows, programs = parse_powershell(json.dumps(PS))
    assert programs[40]["exe"].endswith("tool.exe")
    assert any(row["remote_ip"] == "203.0.113.9" and row["pid"] == 40 for row in rows)
    assert any(row["proto"] == "UDP" and row["local_port"] == 53 for row in rows)
    parsed = parse_netstat(NETSTAT)
    assert any(row["pid"] == 0 and row["local_port"] == 4444 for row in parsed)
    assert any(row["local_ip"] == "fe80::1" for row in parsed)
    assert is_ignored("::1")
    assert is_ignored("127.0.0.1")
    assert is_ignored("fe80::1")
    assert is_ignored("169.254.1.1")
    assert not is_ignored("203.0.113.9")
    assert is_private_lan("192.168.1.20")
    assert not is_private_lan("203.0.113.9")


def test_rules_fire_once_and_the_listener_baseline_is_silent_first(home, monkeypatch):
    exe = r"C:\Temp\tool.exe"
    other = r"C:\Program Files\app.exe"
    rows = [
        {
            "proto": "TCP",
            "local_ip": "192.168.1.5",
            "local_port": 50000,
            "remote_ip": "203.0.113.9",
            "remote_port": 443,
            "state": "ESTABLISHED",
            "pid": 40,
        },
        {
            "proto": "TCP",
            "local_ip": "0.0.0.0",
            "local_port": 4444,
            "remote_ip": "0.0.0.0",
            "remote_port": 0,
            "state": "LISTENING",
            "pid": 41,
        },
        {
            "proto": "TCP",
            "local_ip": "127.0.0.1",
            "local_port": 9,
            "remote_ip": "127.0.0.1",
            "remote_port": 9,
            "state": "ESTABLISHED",
            "pid": 40,
        },
    ]
    programs = {
        40: {"exe": exe, "created": "2026-06-01T12:00:00Z"},
        41: {"exe": other, "created": "2026-06-01T12:00:00Z"},
    }
    allow = {"paths": [], "remote": [], "ports": []}
    first = build_report(
        rows,
        programs,
        flagged={exe.replace("\\", "/").replace("/", "\\").casefold()},
        allow=allow,
        block=("203.0.113.0/24",),
        seen=set(),
        listeners=set(),
        baseline_ready=False,
    )
    rules = {item["rule"] for item in first["findings"]}
    assert "flagged-program" in rules
    assert "blocklist" in rules
    assert "new-listener" not in rules
    assert first["listeners"]
    second = build_report(
        rows,
        programs,
        flagged={exe.casefold()},
        allow=allow,
        block=("203.0.113.0/24",),
        seen=set(first["seen"]),
        listeners={(other.casefold(), 4444)},
        baseline_ready=True,
    )
    assert second["findings"] == []
    added = list(rows)
    added.append(
        {
            "proto": "TCP",
            "local_ip": "0.0.0.0",
            "local_port": 5555,
            "remote_ip": "0.0.0.0",
            "remote_port": 0,
            "state": "LISTENING",
            "pid": 41,
        }
    )
    third = build_report(
        added,
        programs,
        flagged=set(),
        allow=allow,
        block=(),
        seen=set(first["seen"]),
        listeners={(other.casefold(), 4444)},
        baseline_ready=True,
    )
    assert [item["rule"] for item in third["findings"]] == ["new-listener"]
    suppressed = build_report(
        rows,
        programs,
        flagged={exe.casefold()},
        allow={"paths": [exe, other], "remote": [], "ports": []},
        block=("203.0.113.0/24",),
        seen=set(),
        listeners=set(),
        baseline_ready=True,
    )
    assert suppressed["findings"] == []
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "module", "run", "connections"]) == 1
    monkeypatch.setattr(
        "wraith.modules.connections_check.collect_connections",
        lambda: ([], {}),
    )
    from wraith.cli import main as cli_main

    assert (
        cli_main(
            ["--home", str(home), "module", "grant", "connections", "host:connections"]
        )
        == 0
    )
    assert (
        cli_main(
            ["--home", str(home), "module", "grant", "connections", "findings:write"]
        )
        == 0
    )
    assert cli_main(["--home", str(home), "module", "run", "connections"]) == 0
    with WraithCore.open(home) as core:
        assert core.conn.execute("SELECT COUNT(*) AS n FROM action_runs").fetchone()["n"] == 0


def test_firewall_policy_gates_private_gateway_and_suggestion_only(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    calls = []

    def runner(argv):
        calls.append(list(argv))
        if argv[:2] == ["route", "print"]:
            return 0, "0.0.0.0          0.0.0.0      203.0.113.1     192.168.1.5     25\n", ""
        return 0, "Ok.\n", ""

    monkeypatch.setattr("wraith.actions.firewall.run_argv", runner)
    monkeypatch.setattr("wraith.actions.runner._gateway_text", lambda: "203.0.113.1")
    program = r"C:\Temp\tool.exe"

    def add(core, *, rule: str, remote: str, severity: str = "high"):
        evidence = (
            f"rule: {rule} | remote: {remote} | remote_port: 443 | "
            f"program: {program} | path: {program} | pid: 40 | "
            f"created: 2026-06-01T12:00:00Z | local_port: 50000"
        )
        return add_finding(
            core.conn,
            title=f"connection {rule}",
            severity=severity,
            disposition="verified",
            evidence=evidence,
            source_module="connections",
        )

    with WraithCore.open(home) as core:
        finding_id = add(core, rule="flagged-program", remote="198.51.100.9")
        assert respond_to_new_findings(core, since_id=finding_id - 1, admin=True) == []
    assert calls == []

    assert main(["--home", str(home), "defense", "dryrun"]) == 0
    with WraithCore.open(home) as core:
        respond_to_new_findings(core, since_id=finding_id - 1, admin=True)
        row = core.conn.execute(
            "SELECT status, summary FROM action_runs WHERE action_name = 'firewallrule'"
        ).fetchone()
    assert row["status"] == "dry_run"
    assert "would have run firewallrule" in row["summary"]
    assert calls == []

    assert main(["--home", str(home), "defense", "arm", "--for", "2h", "--yes"]) == 0
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        respond_to_new_findings(core, since_id=finding_id - 1, admin=True)
        skipped = core.conn.execute("SELECT summary FROM action_runs").fetchone()["summary"]
    assert "not granted" in skipped
    assert calls == []

    _grant(home, "action:firewallrule")
    assert main(["--home", str(home), "respond", "auto", "enable", "firewallrule"]) == 0
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        respond_to_new_findings(core, since_id=finding_id - 1, admin=True)
    assert calls
    assert calls[0][0:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]
    assert calls[0][5].startswith("name=WRAITH-")
    assert "dir=out" in calls[0]
    assert any(part.startswith("program=") for part in calls[0])
    assert add_rule_argv("WRAITH-abcd1234", program=program)[5] == "name=WRAITH-abcd1234"

    calls.clear()
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        private_id = add(core, rule="blocklist", remote="10.1.2.3")
        respond_to_new_findings(core, since_id=private_id - 1, admin=True)
        reason = core.conn.execute(
            "SELECT summary FROM action_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()["summary"]
    assert "private" in reason
    assert calls == []

    calls.clear()
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        gateway_id = add(core, rule="blocklist", remote="203.0.113.1")
        respond_to_new_findings(core, since_id=gateway_id - 1, admin=True)
    assert not any(part.startswith("name=WRAITH-") for argv in calls for part in argv)

    calls.clear()
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        listener_id = add(
            core, rule="new-listener", remote="198.51.100.20", severity="medium"
        )
        respond_to_new_findings(core, since_id=listener_id - 1, admin=True)
        text = core.conn.execute(
            "SELECT summary FROM action_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()["summary"]
    assert "suggestion only" in text
    assert calls == []
