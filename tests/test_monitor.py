"""Monitor checks, stop file, and autostart. OS calls are mocked."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from wraith.cli import main
from wraith.config import load_config, save_config
from wraith.core.lifecycle import WraithCore
from wraith.monitor.autostart import (
    RUN_SUBKEY,
    VALUE_NAME,
    disable_login_entry,
    enable_login_entry,
    login_command,
)
from wraith.monitor.loop import serve
from wraith.monitor.process import process_alive
from wraith.monitor.startup import (
    _SCHTASKS,
    collect_startup,
    parse_schtasks_csv,
    query_scheduled_tasks,
    read_run_keys,
)


def _grant(home: Path, module: str, *permissions: str) -> None:
    for permission in permissions:
        assert main(["--home", str(home), "module", "grant", module, permission]) == 0


def _set_paths(home: Path, paths: list[str]) -> None:
    cfg = load_config(home / "config.json")
    cfg.monitor_paths = tuple(paths)
    save_config(home / "config.json", cfg)


def _finding_count(home: Path) -> int:
    with WraithCore.open(home) as core:
        row = core.conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()
        return int(row["n"])


def _actions(home: Path) -> list[str]:
    with WraithCore.open(home) as core:
        rows = core.conn.execute("SELECT action FROM events ORDER BY id").fetchall()
        return [row["action"] for row in rows]


def test_files_check_is_denied_until_both_permissions_are_granted(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "module", "run", "files"]) == 1
    assert "host:files" in capsys.readouterr().err
    _grant(home, "files", "host:files")
    capsys.readouterr()
    assert main(["--home", str(home), "module", "run", "files"]) == 1
    assert "findings:write" in capsys.readouterr().err


def test_files_baseline_then_reports_changes_without_writing(home, tmp_path, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    watched = tmp_path / "hosts"
    original = "127.0.0.1 localhost\n"
    watched.write_text(original, encoding="utf-8")
    before = watched.stat().st_mtime_ns
    _set_paths(home, [str(watched)])
    _grant(home, "files", "host:files", "findings:write")
    capsys.readouterr()

    assert main(["--home", str(home), "module", "run", "files"]) == 0
    first = capsys.readouterr().out
    assert "files baseline established (1 item)" in first
    assert _finding_count(home) == 0
    assert watched.read_text(encoding="utf-8") == original
    assert watched.stat().st_mtime_ns == before

    watched.write_text(original + "# changed\n", encoding="utf-8")
    assert main(["--home", str(home), "module", "run", "files"]) == 0
    second = capsys.readouterr().out
    assert "files check: 0 added, 1 changed, 0 removed" in second
    assert main(["--home", str(home), "finding", "list"]) == 0
    listed = capsys.readouterr().out
    assert "verified" in listed
    assert "file changed" in listed
    assert main(["--home", str(home), "module", "run", "files"]) == 0
    third = capsys.readouterr().out
    assert "files check: 0 added, 0 changed, 0 removed" in third
    assert _finding_count(home) == 1
    assert main(["--home", str(home), "audit", "verify"]) == 0

    watched.unlink()
    capsys.readouterr()
    assert main(["--home", str(home), "module", "run", "files"]) == 0
    assert "1 removed" in capsys.readouterr().out
    assert not watched.exists()


def test_files_ignore_bytecode_and_do_not_store_file_contents(home, tmp_path, capsys):
    token = "ghp_" + ("b" * 20)
    assert main(["--home", str(home), "init"]) == 0
    folder = tmp_path / "code"
    folder.mkdir()
    (folder / "app.py").write_text("print('ok')\n", encoding="utf-8")
    cache = folder / "__pycache__"
    cache.mkdir()
    (cache / "app.cpython-313.pyc").write_bytes(token.encode("utf-8"))
    (folder / "skip.pyc").write_bytes(token.encode("utf-8"))
    _set_paths(home, [str(folder)])
    _grant(home, "files", "host:files", "findings:write")
    capsys.readouterr()
    assert main(["--home", str(home), "module", "run", "files"]) == 0
    assert "baseline established (1 item)" in capsys.readouterr().out
    (folder / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (cache / "other.pyc").write_bytes(b"changed")
    assert main(["--home", str(home), "module", "run", "files"]) == 0
    assert "0 added, 0 changed, 0 removed" in capsys.readouterr().out
    blob = (home / "wraith.db").read_bytes()
    assert token.encode() not in blob
    assert b"print('ok')" not in blob


def test_directory_add_is_one_finding(home, tmp_path, capsys):
    assert main(["--home", str(home), "init"]) == 0
    folder = tmp_path / "startup"
    folder.mkdir()
    (folder / "a.txt").write_text("a\n", encoding="utf-8")
    _set_paths(home, [str(folder)])
    _grant(home, "files", "host:files", "findings:write")
    capsys.readouterr()
    assert main(["--home", str(home), "module", "run", "files"]) == 0
    (folder / "b.txt").write_text("b\n", encoding="utf-8")
    assert main(["--home", str(home), "module", "run", "files"]) == 0
    assert "1 added, 0 changed, 0 removed" in capsys.readouterr().out


def test_unreadable_path_does_not_wipe_the_baseline(home, tmp_path, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    watched = tmp_path / "hosts"
    watched.write_text("one\n", encoding="utf-8")
    _set_paths(home, [str(watched)])
    _grant(home, "files", "host:files", "findings:write")
    capsys.readouterr()
    assert main(["--home", str(home), "module", "run", "files"]) == 0
    capsys.readouterr()

    real_open = Path.open

    def broken_open(self, mode="r", *args, **kwargs):
        if self == watched and "r" in mode and "w" not in mode:
            raise OSError("denied")
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", broken_open)
    assert main(["--home", str(home), "module", "run", "files"]) == 0
    output = capsys.readouterr().out
    assert "0 added, 0 changed, 0 removed" in output
    assert "source error" in output
    assert _finding_count(home) == 0


class _Key:
    def __init__(self, values):
        self.values = values


class _ReadReg:
    HKEY_CURRENT_USER = "HKCU"
    HKEY_LOCAL_MACHINE = "HKLM"
    KEY_READ = 0x20019
    KEY_SET_VALUE = 0x0002

    def __init__(self, data):
        self.data = data
        self.accesses: list[int] = []
        self.writes = 0

    def OpenKey(self, hive, subkey, reserved=0, access=0x20019):
        self.accesses.append(access)
        if access & self.KEY_SET_VALUE:
            self.writes += 1
            raise AssertionError("startup check requested write access")
        values = self.data.get((hive, subkey))
        if values is None:
            raise FileNotFoundError(subkey)
        return _Key(values)

    def EnumValue(self, key, index):
        if index >= len(key.values):
            raise OSError(22, "no more values")
        return key.values[index]

    def CloseKey(self, key):
        return None

    def SetValueEx(self, *args):
        self.writes += 1
        raise AssertionError("SetValueEx")

    def DeleteValue(self, *args):
        self.writes += 1
        raise AssertionError("DeleteValue")


def test_registry_reader_is_read_only_and_hashes_values():
    reg = _ReadReg(
        {
            ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"): [
                ("OneDrive", r"C:\Program Files\OneDrive\OneDrive.exe", 1)
            ]
        }
    )
    items, details, errors, retain = read_run_keys(reg)
    assert errors == []
    assert retain == []
    assert reg.writes == 0
    assert reg.accesses
    assert set(reg.accesses) == {reg.KEY_READ}
    key = (
        "reg:HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDrive"
    )
    assert key in items
    assert len(items[key]) == 64
    assert "OneDrive.exe" in details[key]
    assert "ghp_" not in "".join(details.values())


def test_registry_secret_is_redacted_and_not_stored(home, capsys):
    token = "ghp_" + ("c" * 20)
    reg = _ReadReg(
        {
            ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"): [
                ("Helper", token, 1)
            ]
        }
    )

    def fake_collect():
        return collect_startup(reg=reg, folders=[], task_runner=lambda: _HEADER)

    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "startup", "host:startup", "findings:write")
    capsys.readouterr()
    monkey = pytest.MonkeyPatch()
    monkey.setattr("wraith.modules.startup_check.collect_startup", fake_collect)
    try:
        assert main(["--home", str(home), "module", "run", "startup"]) == 0
        assert "baseline established" in capsys.readouterr().out
        reg.data[("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run")] = [
            ("Helper", token + "x", 1),
            ("New", r"C:\Tools\new.exe", 1),
        ]
        assert main(["--home", str(home), "module", "run", "startup"]) == 0
        output = capsys.readouterr().out
        assert "1 added" in output
        assert "1 changed" in output
    finally:
        monkey.undo()
    blob = (home / "wraith.db").read_bytes() + (home / "config.json").read_bytes()
    log = home / "logs" / "wraith.log"
    if log.exists():
        blob += log.read_bytes()
    assert token.encode() not in blob
    assert main(["--home", str(home), "audit", "verify"]) == 0


_HEADER = '"TaskName","Next Run Time","Status"\n'


def test_schtasks_ignores_next_run_time_and_reports_additions():
    first = _HEADER + '"\\A","10:00:00","Ready"\n'
    later = _HEADER + '"\\A","11:00:00","Ready"\n'
    added = later + '"\\B","12:00:00","Ready"\n'
    changed = _HEADER + '"\\A","11:00:00","Disabled"\n'
    assert set(parse_schtasks_csv(first)) == {"task:\\A"}
    assert parse_schtasks_csv(first)["task:\\A"][0] == parse_schtasks_csv(later)["task:\\A"][0]
    assert "task:\\B" in parse_schtasks_csv(added)
    assert parse_schtasks_csv(first)["task:\\A"][0] != parse_schtasks_csv(changed)["task:\\A"][0]


def test_schtasks_failure_does_not_look_like_removal():
    good = _HEADER + '"\\A","10:00:00","Ready"\n'

    def succeed():
        return good

    def fail():
        raise OSError("schtasks missing")

    items, _details, error = query_scheduled_tasks(succeed)
    assert error is None
    assert "task:\\A" in items
    empty, _details, error = query_scheduled_tasks(fail)
    assert empty == {}
    assert error == "scheduled task list was not read"
    snap = collect_startup(reg=_ReadReg({}), folders=[], task_runner=fail)
    assert "task:\\A" not in snap.items
    assert "^task:" in snap.retain
    assert any(item.startswith("scheduled task") for item in snap.errors)


def test_schtasks_command_is_query_only(monkeypatch):
    seen = {}

    class _Proc:
        returncode = 0
        stdout = _HEADER.encode("utf-8")
        stderr = b""

    def fake_run(*args, **kwargs):
        command = args[0] if args else kwargs.get("args")
        seen["args"] = list(command)
        seen["shell"] = kwargs.get("shell", False)
        return _Proc()

    monkeypatch.setattr("wraith.monitor.startup.subprocess.run", fake_run)
    items, _details, error = query_scheduled_tasks()
    assert error is None
    assert seen["args"] == list(_SCHTASKS)
    assert "/delete" not in seen["args"]
    assert "/change" not in seen["args"]
    assert "/create" not in seen["args"]
    assert seen["shell"] is False
    assert items == {}


def test_collect_startup_on_this_host_does_not_raise():
    snap = collect_startup()
    assert isinstance(snap.items, dict)
    assert isinstance(snap.errors, tuple)


def test_startup_module_denied_without_a_grant(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "module", "run", "startup"]) == 1
    assert "host:startup" in capsys.readouterr().err


def test_serve_exits_when_the_stop_file_appears(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()

    def pause(_seconds: float) -> None:
        (home / "monitor.stop").write_text("stop\n", encoding="utf-8")

    with WraithCore.open(home) as core:
        assert serve(core, pause=pause) == 0
    assert not (home / "monitor.pid").exists()
    assert not (home / "monitor.stop").exists()
    assert "monitor.start" in _actions(home)
    assert "monitor stopped" in capsys.readouterr().out


def test_start_refuses_a_live_pid_and_stop_writes_the_stop_file(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    (home / "monitor.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
    assert process_alive(os.getpid())
    assert main(["--home", str(home), "monitor", "start"]) == 1
    assert "already running" in capsys.readouterr().err
    assert main(["--home", str(home), "monitor", "stop"]) == 0
    assert "monitor stop requested" in capsys.readouterr().out
    assert (home / "monitor.stop").read_text(encoding="utf-8") == "stop\n"
    assert "monitor.stop" in _actions(home)
    assert main(["--home", str(home), "audit", "verify"]) == 0


def test_stop_when_nothing_is_running(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "monitor", "stop"]) == 1
    assert "not running" in capsys.readouterr().err
    assert "monitor.stop" not in _actions(home)


def test_stale_pid_can_be_replaced(home):
    assert main(["--home", str(home), "init"]) == 0
    stale = 2**31 - 1
    if process_alive(stale):
        pytest.skip("unexpected live pid")
    (home / "monitor.pid").write_text(f"{stale}\n", encoding="utf-8")

    def pause(_seconds: float) -> None:
        (home / "monitor.stop").write_text("stop\n", encoding="utf-8")

    with WraithCore.open(home) as core:
        assert serve(core, pause=pause) == 0
    assert not (home / "monitor.pid").exists()


def test_monitor_cli_start_and_stop(home):
    assert main(["--home", str(home), "init"]) == 0
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    proc = subprocess.Popen(
        [sys.executable, "-m", "wraith", "--home", str(home), "monitor", "start"],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = __import__("time").time() + 15
        pid_file = home / "monitor.pid"
        while __import__("time").time() < deadline and not pid_file.exists():
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise AssertionError(f"monitor exited early\n{out}\n{err}")
            __import__("time").sleep(0.05)
        assert pid_file.is_file()
        assert main(["--home", str(home), "monitor", "stop"]) == 0
        stdout, stderr = proc.communicate(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    assert proc.returncode == 0, stderr
    assert "monitor started" in stdout
    assert "monitor stopped" in stdout
    assert not (home / "monitor.pid").exists()
    actions = _actions(home)
    assert "monitor.start" in actions
    assert "monitor.stop" in actions


def test_status_reports_a_live_monitor_pid(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "--json", "status"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["daemon"] is False
    assert payload["monitor_running"] is False
    (home / "monitor.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
    assert main(["--home", str(home), "--json", "status"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["monitor_running"] is True


class _WriteReg:
    HKEY_CURRENT_USER = "HKCU"
    KEY_SET_VALUE = 0x0002
    KEY_READ = 0x20019
    REG_SZ = 1

    def __init__(self):
        self.values: dict[tuple, str] = {}
        self.deleted: list[tuple] = []

    def CreateKey(self, hive, subkey):
        return ("created", hive, subkey)

    def OpenKey(self, hive, subkey, reserved=0, access=0):
        return ("opened", hive, subkey, access)

    def SetValueEx(self, key, name, reserved, typ, value):
        assert key[0] == "created"
        assert key[1] == self.HKEY_CURRENT_USER
        assert key[2] == RUN_SUBKEY
        assert typ == self.REG_SZ
        self.values[(key[2], name)] = value

    def DeleteValue(self, key, name):
        assert key[3] == self.KEY_SET_VALUE
        token = (key[2], name)
        if token not in self.values:
            raise FileNotFoundError(name)
        self.deleted.append(token)
        del self.values[token]

    def CloseKey(self, key):
        return None


def test_autostart_writer_sets_and_deletes_the_run_value():
    reg = _WriteReg()
    enable_login_entry(r'"C:\WRAITH\wraith.cmd" monitor start', reg=reg)
    assert reg.values[(RUN_SUBKEY, VALUE_NAME)].endswith("monitor start")
    disable_login_entry(reg=reg)
    assert reg.deleted == [(RUN_SUBKEY, VALUE_NAME)]
    with pytest.raises(Exception, match="already off"):
        disable_login_entry(reg=reg)


def test_autostart_commands_are_audited_and_off_by_default(home, monkeypatch, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    calls: list[str] = []

    def fake_enable(command, *, reg=None):
        calls.append(command)

    def fake_disable(*, reg=None):
        calls.append("disable")

    monkeypatch.setattr("wraith.monitor.autostart.enable_login_entry", fake_enable)
    monkeypatch.setattr("wraith.monitor.autostart.disable_login_entry", fake_disable)
    assert main(["--home", str(home), "monitor", "autostart", "enable"]) == 0
    enabled = capsys.readouterr().out
    assert "autostart enabled" in enabled
    assert calls and calls[0].endswith("monitor start")
    assert "monitor.autostart.enable" in _actions(home)
    assert main(["--home", str(home), "monitor", "autostart", "disable"]) == 0
    assert "autostart disabled" in capsys.readouterr().out
    assert calls[-1] == "disable"
    assert "monitor.autostart.disable" in _actions(home)
    assert main(["--home", str(home), "audit", "verify"]) == 0


def test_login_command_uses_the_default_home_without_a_flag(home, tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    default = (tmp_path / ".wraith").resolve()
    command = login_command(default)
    assert "--home" not in command
    assert command.endswith("-m wraith monitor start")
    other = tmp_path / "custom"
    custom = login_command(other)
    assert "--home" in custom
    assert str(other.resolve()) in custom
