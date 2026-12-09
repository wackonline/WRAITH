"""Self-check parsing, host limits, and report text. Sockets and OS calls are mocked."""

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from wraith.cli import main
from wraith.core.lifecycle import WraithCore
from wraith.dashboard.view import collect_view
from wraith.errors import WraithError
from wraith.selfcheck.hardening import (
    PASS,
    WARN,
    FAIL,
    review_all,
    review_auto_login,
    review_bitlocker,
    review_defender,
    review_execution_policy,
    review_firewall,
    review_guest,
    review_listeners,
    review_rdp,
    review_shares,
    review_smbv1,
    review_uac,
    review_windows_update,
)
from wraith.selfcheck.hosts import registrable, target_for_scan
from wraith.selfcheck.inventory import format_inventory, parse_inventory
from wraith.selfcheck.ports import parse_ports, scan_ports
from wraith.selfcheck.report import render_html, render_text, write_report
from wraith.selfcheck.windows import READ_COMMANDS


def _sample_inventory() -> dict:
    return parse_inventory(
        {
            "os": {"name": "Windows 11 Home", "version": "10.0.26200", "build": "26200"},
            "programs": [{"name": "Example", "version": "1.2", "publisher": "Contoso"}],
            "startup": [{"name": "OneDrive", "command": "OneDrive.exe"}],
            "listening": [{"address": "127.0.0.1", "port": "135", "program": "svchost"}],
            "users": [{"name": "OPERATOR", "enabled": True, "groups": ["Users", "Administrators"]}],
            "shares": [{"name": "IPC$", "path": ""}],
            "features": [{"name": "NetFx3", "enabled": True}],
        }
    )


def _good_facts() -> dict:
    return {
        "firewall": {"Domain": True, "Private": True, "Public": True},
        "smbv1": False,
        "rdp_enabled": False,
        "rdp_nla": False,
        "uac_enabled": True,
        "uac_level": 5,
        "bitlocker": "on",
        "update_running": True,
        "update_last": "2026-05-20",
        "guest_enabled": False,
        "auto_login": False,
        "execution_policy": "RemoteSigned",
        "shares": ["IPC$"],
        "listeners": [{"address": "127.0.0.1", "port": 135, "program": "svchost"}],
        "defender": {"realtime": True, "antivirus": True, "error": ""},
    }


def test_inventory_parsing_and_text():
    inventory = _sample_inventory()
    assert inventory["os"]["build"] == "26200"
    assert inventory["programs"][0]["publisher"] == "Contoso"
    assert inventory["listening"][0]["port"] == 135
    assert inventory["users"][0]["groups"] == ["Users", "Administrators"]
    text = format_inventory(inventory)
    assert "Windows 11 Home" in text
    assert "Example 1.2" in text
    assert "OneDrive.exe" in text
    assert "127.0.0.1:135" in text
    assert "Administrators" in text
    assert "NetFx3 enabled" in text


def test_each_hardening_check_pass_warn_fail():
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    assert review_firewall({"Domain": True, "Private": True, "Public": True}).status == PASS
    assert review_firewall({"Domain": True, "Private": True, "Public": False}).status == FAIL
    assert review_firewall(None).status == WARN
    assert review_smbv1(False).status == PASS
    assert review_smbv1(True).status == FAIL
    assert review_smbv1(None).status == WARN
    assert review_rdp(False, False).status == PASS
    assert review_rdp(True, True).status == PASS
    assert review_rdp(True, False).status == FAIL
    assert review_rdp(None, None).status == WARN
    assert review_uac(True, 5).status == PASS
    assert review_uac(True, 2).status == PASS
    assert review_uac(False, 5).status == FAIL
    assert review_uac(True, 0).status == FAIL
    assert review_uac(None, None).status == WARN
    assert review_bitlocker("on").status == PASS
    assert review_bitlocker("off").status == WARN
    assert review_bitlocker(None).status == WARN
    assert review_windows_update(True, "2026-05-20", now=now).status == PASS
    assert review_windows_update(True, "2026-01-01", now=now).status == WARN
    assert review_windows_update(False, "2026-05-20", now=now).status == FAIL
    assert review_windows_update(None, None, now=now).status == WARN
    assert review_guest(False).status == PASS
    assert review_guest(True).status == FAIL
    assert review_guest(None).status == WARN
    assert review_auto_login(False).status == PASS
    assert review_auto_login(True).status == FAIL
    assert review_auto_login(None).status == WARN
    assert review_execution_policy("Restricted").status == PASS
    assert review_execution_policy("Unrestricted").status == WARN
    assert review_execution_policy("Bypass").status == FAIL
    assert review_execution_policy(None).status == WARN
    assert review_shares(["IPC$"]).status == PASS
    assert review_shares(["Public"]).status == WARN
    assert review_shares(None).status == WARN
    assert review_listeners([{"address": "127.0.0.1", "port": 135, "program": "svchost"}]).status == PASS
    assert review_listeners([{"address": "0.0.0.0", "port": 445, "program": "System"}]).status == WARN
    assert review_listeners(None).status == WARN
    assert review_defender({"realtime": True, "antivirus": True, "error": ""}).status == PASS
    assert review_defender({"realtime": False, "antivirus": True, "error": ""}).status == FAIL
    assert review_defender({"error": "status was not read"}).status == WARN
    failed = review_all({"firewall": {"Domain": False, "Private": True, "Public": True}})
    assert failed[0].status == FAIL
    assert "does not change" in failed[0].fix or "does not" in failed[0].fix.lower() or "Windows Security" in failed[0].fix


def test_defender_commands_are_read_only():
    blob = "\n".join(" ".join(command) for command in READ_COMMANDS)
    for banned in ("Set-MpPreference", "Start-MpScan", "Set-NetFirewallProfile", "taskkill", "netsh"):
        assert banned not in blob


def test_host_registration_refuses_public_addresses(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    assert registrable("192.168.1.20") == "192.168.1.20"
    assert registrable("10.1.2.3") == "10.1.2.3"
    assert registrable("172.16.5.5") == "172.16.5.5"
    assert registrable("fd00::10") == "fd00::10"
    assert registrable("127.0.0.1") == "127.0.0.1"
    for public in ("8.8.8.8", "1.1.1.1", "172.15.5.5", "2001:db8::1"):
        with pytest.raises(WraithError, match="public"):
            registrable(public)
    assert main(["--home", str(home), "selfcheck", "hosts", "add", "8.8.8.8", "--label", "dns"]) == 1
    assert "public" in capsys.readouterr().err
    assert main(
        ["--home", str(home), "selfcheck", "hosts", "add", "192.168.1.20", "--label", "nas"]
    ) == 0
    with WraithCore.open(home) as core:
        assert core.config.selfcheck_hosts == (("192.168.1.20", "nas"),)


def test_port_check_refuses_unregistered_and_public_targets(home, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    calls = []

    def connector(host, port, timeout):
        calls.append((host, port))
        return False

    monkeypatch.setattr("wraith.selfcheck.ports.connect_tcp", connector)
    assert main(["--home", str(home), "selfcheck", "ports", "8.8.8.8", "--ports", "80"]) == 1
    assert "public" in capsys.readouterr().err
    assert calls == []
    assert main(["--home", str(home), "selfcheck", "ports", "10.1.2.3", "--ports", "80"]) == 1
    assert "not registered" in capsys.readouterr().err
    assert calls == []
    with pytest.raises(WraithError, match="public"):
        target_for_scan("8.8.8.8", ())
    with pytest.raises(WraithError, match="not registered"):
        target_for_scan("10.9.9.9", ())
    assert target_for_scan("127.0.0.1", ())[0] == "127.0.0.1"


def test_port_limits_concurrency_and_count():
    with pytest.raises(WraithError, match="1024"):
        parse_ports(",".join(str(port) for port in range(1, 1026)))
    state = {"current": 0, "max": 0}
    lock = threading.Lock()

    def connector(host, port, timeout):
        with lock:
            state["current"] += 1
            state["max"] = max(state["max"], state["current"])
        time.sleep(0.02)
        with lock:
            state["current"] -= 1
        return port == 9

    result = scan_ports("127.0.0.1", range(1, 41), timeout=0.2, concurrency=32, connector=connector)
    assert result["checked"] == 40
    assert state["max"] <= 32
    assert state["max"] > 1
    assert result["open"] == [{"port": 9, "warning": ""}]
    warned = scan_ports("127.0.0.1", (23, 80), timeout=0.2, concurrency=2, connector=lambda *_a: True)
    assert warned["open"][0]["warning"]
    assert "Telnet" in warned["open"][0]["warning"]
    with pytest.raises(WraithError, match="32"):
        scan_ports("127.0.0.1", (80,), timeout=0.2, concurrency=33, connector=lambda *_a: False)


def test_port_run_is_audited_and_does_not_arm_an_action(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "defense", "arm", "--for", "2h", "--yes"]) == 0
    monkeypatch.setattr("wraith.selfcheck.ports.connect_tcp", lambda *_args: False)
    assert main(["--home", str(home), "selfcheck", "ports", "127.0.0.1", "--ports", "80,443"]) == 0
    with WraithCore.open(home) as core:
        detail = core.conn.execute(
            "SELECT detail FROM events WHERE action = 'selfcheck.ports'"
        ).fetchone()["detail"]
        actions = core.conn.execute("SELECT COUNT(*) AS n FROM action_runs").fetchone()["n"]
        findings = core.conn.execute(
            "SELECT COUNT(*) AS n FROM findings WHERE source_module = 'selfcheck'"
        ).fetchone()["n"]
    payload = json.loads(detail)
    assert payload["target"] == "127.0.0.1"
    assert payload["ports"] == 2
    assert actions == 0
    assert findings == 0


def test_report_contains_inventory_and_checks(home):
    assert main(["--home", str(home), "init"]) == 0
    inventory = _sample_inventory()
    checks = review_all(_good_facts())
    ports = {"target": "127.0.0.1", "checked": 2, "open": [{"port": 21, "warning": "FTP can send a password without encryption. Turn it off if you do not need it."}]}
    text = render_text(inventory, checks, ports)
    assert "Windows 11 Home" in text
    assert "PASS firewall" in text
    assert "open 21" in text
    assert "Nothing was changed" in text
    page = render_html(inventory, checks, ports)
    assert "<script" not in page
    assert "Windows 11 Home" in page
    nasty = parse_inventory({"os": {"name": "<script>", "version": "1", "build": "1"}})
    assert "<script>" not in render_html(nasty, checks, None)
    path = write_report(home, inventory, checks, ports, html_copy=True)
    assert path.name == "selfcheck-report.txt"
    assert (home / "selfcheck-report.html").is_file()
    with WraithCore.open(home) as core:
        assert "Windows 11 Home" in collect_view(core)["selfcheck_report"]


def test_inventory_command_does_not_require_an_arm_state(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "--json", "selfcheck", "inventory"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert "os" in payload
    assert payload["note"] == "not read on this system"
