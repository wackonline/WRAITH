"""Network, sign-in, and Defender checks. OS commands are mocked."""

import inspect
import json

import pytest

from wraith.cli import main
from wraith.core.lifecycle import WraithCore
from wraith.monitor.antivirus import POWERSHELL_ARGV, collect_antivirus, parse_defender_status
from wraith.monitor.logins import QUERY_ARGV, collect_logins, parse_query_user, read_last_user
from wraith.monitor.network import (
    NETSTAT_ARGV,
    TASKLIST_ARGV,
    build_network,
    collect_network,
)
from wraith.monitor.snapshot import Snapshot

_TASK = (
    '"Image Name","PID","Session Name","Session#","Mem Usage"\n'
    '"svchost.exe","900","Services","0","10,000 K"\n'
    '"chrome.exe","1200","Console","1","100,000 K"\n'
    '"dns.exe","800","Services","0","4,000 K"\n'
)
_NET = """\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       900
  TCP    127.0.0.1:50433        127.0.0.1:50434        ESTABLISHED     900
  TCP    192.168.1.20:51500     93.184.216.34:443      ESTABLISHED     1200
  UDP    0.0.0.0:53             *:*                                    800
  TCP    192.168.1.20:51000     1.2.3.4:443            TIME_WAIT       1200
"""
_NET_OTHER_IP = _NET.replace("93.184.216.34", "1.1.1.1")
_NET_NEW_PROCESS = _NET + (
    "  TCP    192.168.1.20:52000     9.9.9.9:443            ESTABLISHED     1300\n"
)
_TASK_NEW = _TASK + '"nc.exe","1300","Console","1","2,000 K"\n'
_NET_NEW_LISTENER = _NET_NEW_PROCESS + (
    "  TCP    0.0.0.0:4444           0.0.0.0:0              LISTENING       1300\n"
)
_REMOTE = "93.184.216.34"


def _grant(home, module, *permissions):
    for permission in permissions:
        assert main(["--home", str(home), "module", "grant", module, permission]) == 0


def _findings(home):
    with WraithCore.open(home) as core:
        rows = core.conn.execute(
            "SELECT title, severity, disposition FROM findings ORDER BY id"
        ).fetchall()
        return [(row["title"], row["severity"], row["disposition"]) for row in rows]


def _db_bytes(home):
    blob = (home / "wraith.db").read_bytes()
    log = home / "logs" / "wraith.log"
    if log.exists():
        blob += log.read_bytes()
    return blob


def test_new_checks_are_denied_until_granted(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    for name, permission in (
        ("network", "host:network"),
        ("logins", "host:logins"),
        ("antivirus", "host:antivirus"),
    ):
        assert main(["--home", str(home), "module", "run", name]) == 1
        assert permission in capsys.readouterr().err
        _grant(home, name, permission)
        capsys.readouterr()
        assert main(["--home", str(home), "module", "run", name]) == 1
        assert "findings:write" in capsys.readouterr().err


def test_network_baseline_ignores_known_processes_and_remote_addresses(home, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "network", "host:network", "findings:write")
    capsys.readouterr()
    scripts = [
        (_NET, _TASK),
        (_NET_OTHER_IP, _TASK),
        (_NET_NEW_PROCESS, _TASK_NEW),
        (_NET_NEW_LISTENER, _TASK_NEW),
    ]

    def fake():
        netstat_text, tasklist_text = scripts.pop(0)
        items, details = build_network(netstat_text, tasklist_text)
        return Snapshot(items=items, details=details, errors=(), retain=())

    monkeypatch.setattr("wraith.modules.network_check.collect_network", fake)
    assert main(["--home", str(home), "module", "run", "network"]) == 0
    assert "network baseline established" in capsys.readouterr().out
    assert _findings(home) == []

    assert main(["--home", str(home), "module", "run", "network"]) == 0
    assert "0 added, 0 changed, 0 removed" in capsys.readouterr().out

    assert main(["--home", str(home), "module", "run", "network"]) == 0
    assert "1 added, 0 changed, 0 removed" in capsys.readouterr().out
    titles = [title for title, _severity, _disp in _findings(home)]
    assert titles == ["process not seen before: nc.exe"]
    assert _REMOTE.encode() not in _db_bytes(home)
    assert b"9.9.9.9" not in _db_bytes(home)

    assert main(["--home", str(home), "module", "run", "network"]) == 0
    assert "1 added, 0 changed, 0 removed" in capsys.readouterr().out
    titles = [title for title, severity, disp in _findings(home)]
    assert "listener added: TCP:0.0.0.0:4444:nc.exe" in titles
    assert all(disp == "verified" for _title, _severity, disp in _findings(home))
    high = [severity for title, severity, _disp in _findings(home) if title.startswith("listener")]
    assert high == ["high"]


def test_network_failure_does_not_clear_the_baseline(home, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "network", "host:network", "findings:write")
    capsys.readouterr()
    state = {"fail": False}

    def fake():
        if state["fail"]:
            return Snapshot(
                items={},
                details={},
                errors=("network list was not read",),
                retain=("^listen:", "^proc:"),
            )
        items, details = build_network(_NET, _TASK)
        return Snapshot(items=items, details=details, errors=(), retain=())

    monkeypatch.setattr("wraith.modules.network_check.collect_network", fake)
    assert main(["--home", str(home), "module", "run", "network"]) == 0
    capsys.readouterr()
    state["fail"] = True
    assert main(["--home", str(home), "module", "run", "network"]) == 0
    output = capsys.readouterr().out
    assert "0 added, 0 changed, 0 removed" in output
    assert "source error" in output
    assert _findings(home) == []


def test_read_only_commands(monkeypatch):
    seen = []

    class _Proc:
        def __init__(self, out: bytes):
            self.returncode = 0
            self.stdout = out
            self.stderr = b""

    def fake_run(*_args, **kwargs):
        command = list(kwargs["args"])
        seen.append(command)
        assert kwargs.get("shell", False) is False
        if command == list(NETSTAT_ARGV):
            return _Proc(b"Active Connections\n")
        if command == list(TASKLIST_ARGV):
            return _Proc(
                b'"Image Name","PID","Session Name","Session#","Mem Usage"\n'
            )
        if command == list(POWERSHELL_ARGV):
            payload = {
                "RealTimeProtectionEnabled": True,
                "AntivirusEnabled": True,
                "AMServiceEnabled": True,
                "AntispywareEnabled": True,
                "IoavProtectionEnabled": True,
            }
            return _Proc(json.dumps(payload).encode("utf-8"))
        if command == list(QUERY_ARGV):
            return _Proc(b"")
        raise AssertionError(command)

    monkeypatch.setattr("wraith.monitor.command.subprocess.run", fake_run)

    class _Missing:
        HKEY_LOCAL_MACHINE = "HKLM"
        KEY_READ = 0x20019
        KEY_SET_VALUE = 0x0002

        def OpenKey(self, _hive, _subkey, reserved=0, access=0):
            assert access == self.KEY_READ
            assert access & self.KEY_SET_VALUE == 0
            raise FileNotFoundError("absent")

        def SetValueEx(self, *_args):
            raise AssertionError("registry write")

    assert collect_network().errors == ()
    status = collect_antivirus()
    assert status.items["av:RealTimeProtectionEnabled"] == "true"
    assert collect_logins(reg=_Missing()).errors == ()
    assert seen == [
        list(NETSTAT_ARGV),
        list(TASKLIST_ARGV),
        list(POWERSHELL_ARGV),
        list(QUERY_ARGV),
    ]
    joined = " ".join(" ".join(command) for command in seen)
    for banned in ("-b", "Set-MpPreference", "Start-MpScan", "wevtutil", "auditpol", "RunAs"):
        assert banned not in joined
    assert "wevtutil" not in inspect.getsource(collect_logins)
    assert "Get-WinEvent" not in inspect.getsource(collect_logins)
    assert "Set-MpPreference" not in inspect.getsource(collect_antivirus)


_SESSION = (
    " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n"
    " >user                  console             1  Active          .  11/25/2026 7:01 AM\n"
)


def test_query_user_ignores_idle_time():
    first = parse_query_user(_SESSION)
    second = parse_query_user(_SESSION.replace(".", "12"))
    assert first == second
    assert first[0]["user"] == "user"
    assert first[0]["logon"] == "11/25/2026 7:01 AM"
    changed = parse_query_user(_SESSION.replace("7:01 AM", "8:15 AM"))
    assert changed[0]["logon"] == "11/25/2026 8:15 AM"


class _LastUser:
    HKEY_LOCAL_MACHINE = "HKLM"
    KEY_READ = 0x20019
    KEY_SET_VALUE = 0x0002

    def __init__(self, value: str):
        self.value = value
        self.accesses: list[int] = []

    def OpenKey(self, hive, subkey, reserved=0, access=0):
        self.accesses.append(access)
        if access & self.KEY_SET_VALUE:
            raise AssertionError("write access")
        return self

    def QueryValueEx(self, _key, name):
        if name == "LastLoggedOnSAMUser":
            return self.value, 1
        raise FileNotFoundError(name)

    def CloseKey(self, _key):
        return None

    def SetValueEx(self, *_args):
        raise AssertionError("SetValueEx")

    def DeleteValue(self, *_args):
        raise AssertionError("DeleteValue")


def test_logins_report_a_new_sign_in_and_redact_secrets(home, monkeypatch, capsys):
    token = "ghp_" + ("d" * 20)
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "logins", "host:logins", "findings:write")
    capsys.readouterr()
    reg = _LastUser(r"PC\user")
    state = {"text": _SESSION, "reg": reg}

    def fake():
        return collect_logins(query_runner=lambda: state["text"], reg=state["reg"])

    monkeypatch.setattr("wraith.modules.logins_check.collect_logins", fake)
    assert main(["--home", str(home), "module", "run", "logins"]) == 0
    assert "logins baseline established" in capsys.readouterr().out
    assert reg.accesses == [reg.KEY_READ]

    state["text"] = _SESSION.replace(".", "4")
    assert main(["--home", str(home), "module", "run", "logins"]) == 0
    assert "0 added, 0 changed, 0 removed" in capsys.readouterr().out

    state["text"] = _SESSION.replace("7:01 AM", "9:00 AM")
    assert main(["--home", str(home), "module", "run", "logins"]) == 0
    assert "0 added, 1 changed, 0 removed" in capsys.readouterr().out

    state["reg"] = _LastUser(token)
    assert main(["--home", str(home), "module", "run", "logins"]) == 0
    assert "0 added, 1 changed, 0 removed" in capsys.readouterr().out
    assert token.encode() not in _db_bytes(home)
    assert main(["--home", str(home), "audit", "verify"]) == 0


def test_last_user_reader_is_read_only():
    reg = _LastUser(r"PC\user")
    value, error, retain = read_last_user(reg)
    assert value == r"PC\user"
    assert error is None
    assert retain == ()
    assert reg.accesses == [reg.KEY_READ]


def test_defender_off_is_one_finding_and_a_failure_is_not_off(home, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "antivirus", "host:antivirus", "findings:write")
    capsys.readouterr()
    state = {"rtp": False, "fail": False}

    def fake():
        if state["fail"]:
            return Snapshot(
                items={},
                details={},
                errors=("defender status was not read",),
                retain=("^av:",),
            )
        payload = {
            "RealTimeProtectionEnabled": state["rtp"],
            "AntivirusEnabled": True,
            "AMServiceEnabled": True,
            "AntispywareEnabled": True,
            "IoavProtectionEnabled": True,
        }
        items, details, missing = parse_defender_status(json.dumps(payload))
        return Snapshot(
            items=items,
            details=details,
            errors=(missing,) if missing else (),
            retain=(),
        )

    monkeypatch.setattr("wraith.modules.antivirus_check.collect_antivirus", fake)
    assert main(["--home", str(home), "module", "run", "antivirus"]) == 0
    first = capsys.readouterr().out
    assert "antivirus baseline established" in first
    assert "real-time protection is off" in first
    assert _findings(home) == []

    assert main(["--home", str(home), "module", "run", "antivirus"]) == 0
    assert "1 added, 0 changed, 0 removed" in capsys.readouterr().out
    assert _findings(home) == [("real-time protection is off", "high", "verified")]

    assert main(["--home", str(home), "module", "run", "antivirus"]) == 0
    assert "0 added, 0 changed, 0 removed" in capsys.readouterr().out
    assert len(_findings(home)) == 1

    state["fail"] = True
    assert main(["--home", str(home), "module", "run", "antivirus"]) == 0
    assert "0 added, 0 changed, 0 removed" in capsys.readouterr().out
    assert len(_findings(home)) == 1

    state["fail"] = False
    state["rtp"] = True
    assert main(["--home", str(home), "module", "run", "antivirus"]) == 0
    assert "real-time protection is on" in [
        title for title, _severity, _disp in _findings(home)
    ]
    turned_on = [row for row in _findings(home) if row[0] == "real-time protection is on"]
    assert turned_on == [("real-time protection is on", "low", "verified")]

    state["rtp"] = False
    assert main(["--home", str(home), "module", "run", "antivirus"]) == 0
    offs = [row for row in _findings(home) if row[0] == "real-time protection is off"]
    assert len(offs) == 2
    assert all(row[1] == "high" for row in offs)
