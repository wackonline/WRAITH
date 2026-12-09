"""Confirmed actions and decoy files. OS calls that need Windows are skipped."""

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from wraith.actions.admin import (
    admin_required_message,
    is_user_admin,
    relaunch_as_admin,
    relaunch_plan,
)
from wraith.actions.auto import automatic_action_allowed, recent_action_count
from wraith.actions.holdfile import hold_file, icacls_argv, restore_file
from wraith.actions.registry import (
    ActionSpec,
    confirm_text,
    holdfile_spec,
    path_from_evidence,
    suggested_action_names,
)
from wraith.actions.runner import perform, undo
from wraith.cli import main
from wraith.config import Config, load_config
from wraith.core.lifecycle import WraithCore
from wraith.decoys import DECOY_TEXT
from wraith.errors import WraithError
from wraith.timeutil import utc_now


def _grant(home: Path, module: str, *permissions: str) -> None:
    for permission in permissions:
        assert main(["--home", str(home), "module", "grant", module, permission]) == 0


def _events(home: Path) -> list[tuple[str, str]]:
    with WraithCore.open(home) as core:
        rows = core.conn.execute(
            "SELECT action, detail FROM events ORDER BY id"
        ).fetchall()
    return [(row["action"], row["detail"]) for row in rows]


def test_confirm_text_and_path_selection():
    spec = holdfile_spec()
    text = confirm_text(spec, "/tmp/notes.txt")
    assert "holding folder" in text
    assert "not deleted" in text
    assert "/tmp/notes.txt" in text
    assert "can be undone" in text
    assert "does not need an administrator" in text
    evidence = "key: /tmp/notes.txt | change: changed | previous: aa | current: bb"
    assert path_from_evidence(evidence) == "/tmp/notes.txt"
    assert suggested_action_names(evidence, "files") == ["holdfile"]
    assert path_from_evidence("key: .../notes.txt | change: changed") is None
    assert suggested_action_names("key: .../notes.txt | change: changed", "files") == []
    assert suggested_action_names("path: /tmp/a.txt | change: missing", "decoys") == ["holdfile"]
    assert suggested_action_names(evidence, "network") == []


def test_hold_round_trip_hash_refusal_and_existing_path(tmp_path):
    source = tmp_path / "notes.txt"
    source.write_text("keep this\n", encoding="utf-8")
    if os.name == "posix":
        source.chmod(0o755)
    holding = tmp_path / "holding"
    record = hold_file(source, holding=holding)
    assert not source.exists()
    held = Path(record["held"])
    assert held.name.endswith(".held")
    assert held.parent == holding
    assert held.read_text(encoding="utf-8") == "keep this\n"
    assert record["original"] == str(source.resolve())
    assert len(record["sha256"]) == 64
    if os.name == "posix":
        assert stat.S_IMODE(held.stat().st_mode) & 0o111 == 0

    held.write_text("changed\n", encoding="utf-8")
    with pytest.raises(WraithError, match="recorded hash"):
        restore_file(record)
    assert held.is_file()
    assert not source.exists()

    held.write_text("keep this\n", encoding="utf-8")
    source.write_text("already here\n", encoding="utf-8")
    with pytest.raises(WraithError, match="already has a file"):
        restore_file(record)
    assert source.read_text(encoding="utf-8") == "already here\n"
    assert held.is_file()

    source.unlink()
    restored = restore_file(record)
    assert restored == str(source)
    assert source.read_text(encoding="utf-8") == "keep this\n"
    assert not held.exists()


def test_hold_refuses_a_system_path_and_a_symlink(tmp_path):
    system = tmp_path / "Windows" / "System32"
    system.mkdir(parents=True)
    target = system / "notes.txt"
    target.write_text("nope\n", encoding="utf-8")
    with pytest.raises(WraithError, match="Nothing was moved"):
        hold_file(target, holding=tmp_path / "holding")
    assert target.is_file()

    folder = tmp_path / "mine"
    folder.mkdir()
    real = folder / "real.txt"
    real.write_text("real\n", encoding="utf-8")
    link = folder / "link.txt"
    try:
        link.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available")
    with pytest.raises(WraithError, match="not a file"):
        hold_file(link, holding=tmp_path / "holding")
    assert real.is_file()


def test_grant_gates_the_action_and_the_audit_records_the_finding(home, tmp_path):
    assert main(["--home", str(home), "init"]) == 0
    source = tmp_path / "flagged.txt"
    source.write_text("flagged\n", encoding="utf-8")
    holding = tmp_path / "holding"
    with WraithCore.open(home) as core:
        with pytest.raises(WraithError, match="wraith module grant actions action:holdfile"):
            perform(
                core,
                "holdfile",
                finding_id=4,
                path=source,
                holding=holding,
            )
    assert source.is_file()
    assert any(
        action == "action.refused" and '"finding_id": 4' in detail
        for action, detail in _events(home)
    )

    _grant(home, "actions", "action:holdfile")
    with WraithCore.open(home) as core:
        message = perform(
            core, "holdfile", finding_id=4, path=source, holding=holding
        )
    assert "Undo token" in message
    assert not source.exists()
    assert any(
        action == "action.run" and '"finding_id": 4' in detail
        for action, detail in _events(home)
    )
    with WraithCore.open(home) as core:
        run_id = int(
            core.conn.execute("SELECT id FROM action_runs").fetchone()["id"]
        )
        restored = undo(core, run_id)
    assert "flagged.txt" in restored
    assert source.read_text(encoding="utf-8") == "flagged\n"
    assert any(action == "action.undo" for action, _detail in _events(home))


def test_admin_required_message_and_relaunch_plan(monkeypatch):
    message = admin_required_message("holdfile")
    assert "Relaunch as admin" in message
    assert "Nothing was changed" in message
    assert "UAC" in message
    plan = relaunch_plan()
    assert plan["verb"] == "runas"
    assert plan["params"] == "-m wraith app"
    assert is_user_admin(checker=lambda: False) is False
    assert is_user_admin(checker=lambda: True) is True
    if sys.platform != "win32":
        assert is_user_admin() is False
    monkeypatch.setattr("wraith.actions.admin.sys.platform", "linux")
    with pytest.raises(WraithError, match="Nothing was started"):
        relaunch_as_admin()


def test_needs_admin_refuses_before_the_file_moves(home, tmp_path, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "actions", "action:holdfile")
    source = tmp_path / "notes.txt"
    source.write_text("stay\n", encoding="utf-8")
    spec = ActionSpec(
        name="holdfile",
        description="needs an administrator in this test",
        needs_admin=True,
        permission="action:holdfile",
        undoable=True,
    )
    monkeypatch.setattr("wraith.actions.runner.get_action", lambda _name: spec)
    with WraithCore.open(home) as core:
        with pytest.raises(WraithError, match="Relaunch as admin"):
            perform(
                core,
                "holdfile",
                finding_id=9,
                path=source,
                holding=tmp_path / "holding",
                admin=False,
            )
    assert source.read_text(encoding="utf-8") == "stay\n"
    assert any(
        action == "action.refused" and "needs_admin" in detail
        for action, detail in _events(home)
    )


@pytest.mark.skipif(sys.platform != "win32", reason="Windows shell32 admin check")
def test_windows_admin_check_uses_shell32(monkeypatch):
    calls = []

    class _Shell:
        def IsUserAnAdmin(self):
            calls.append("IsUserAnAdmin")
            return 0

    monkeypatch.setattr("ctypes.WinDLL", lambda *_args, **_kwargs: _Shell())
    assert is_user_admin() is False
    assert calls == ["IsUserAnAdmin"]


def test_automatic_setting_defaults_off_and_does_not_move_a_file(home, tmp_path):
    cfg = Config.defaults()
    assert cfg.action_auto_holdfile is False
    assert automatic_action_allowed(cfg.action_auto_holdfile, recent_runs=0) is False
    enabled = cfg.with_action_auto(holdfile=True)
    assert automatic_action_allowed(True, recent_runs=0) is True
    assert automatic_action_allowed(enabled.action_auto_holdfile, recent_runs=1) is False

    assert main(["--home", str(home), "init"]) == 0
    source = tmp_path / "notes.txt"
    source.write_text("stay\n", encoding="utf-8")
    assert main(["--home", str(home), "respond", "auto", "enable", "holdfile"]) == 0
    loaded = load_config(home / "config.json")
    assert loaded.action_auto_holdfile is True
    assert loaded.action_rate_limit_seconds == 300
    assert source.read_text(encoding="utf-8") == "stay\n"
    with WraithCore.open(home) as core:
        assert recent_action_count(core.conn, "holdfile", 300) == 0
        core.conn.execute(
            """
            INSERT INTO action_runs (
                action_name, status, summary, created_at
            ) VALUES ('holdfile', 'done', 'test', ?)
            """,
            (utc_now(),),
        )
        core.conn.commit()
        assert recent_action_count(core.conn, "holdfile", 300) == 1
        assert (
            automatic_action_allowed(core.config.action_auto_holdfile, recent_runs=1)
            is False
        )
    assert any(action == "action.auto" for action, _detail in _events(home))
    assert main(["--home", str(home), "respond", "auto", "disable", "holdfile"]) == 0
    assert load_config(home / "config.json").action_auto_holdfile is False


def test_actions_module_does_not_move_a_file(home, tmp_path):
    assert main(["--home", str(home), "init"]) == 0
    source = tmp_path / "notes.txt"
    source.write_text("stay\n", encoding="utf-8")
    assert main(["--home", str(home), "module", "run", "actions"]) == 1
    _grant(home, "actions", "action:holdfile")
    assert main(["--home", str(home), "module", "run", "actions"]) == 0
    assert source.is_file()


def test_icacls_argv_is_a_read_grant():
    argv = icacls_argv(Path("notes.txt.held"), "OPERATOR")
    assert argv[:2] == ["icacls", "notes.txt.held"]
    assert "/grant:r" in argv
    assert "OPERATOR:(R)" in argv


def test_decoy_change_deleted_and_not_repeated(home, tmp_path, capsys):
    assert main(["--home", str(home), "init"]) == 0
    folder = tmp_path / "watch"
    folder.mkdir()
    path = folder / "canary.txt"
    assert main(["--home", str(home), "decoy", "add", str(path)]) == 0
    assert path.read_text(encoding="utf-8") == DECOY_TEXT
    assert "password=" not in DECOY_TEXT
    capsys.readouterr()
    assert main(["--home", str(home), "decoy", "list"]) == 0
    assert str(path) in capsys.readouterr().out
    assert main(["--home", str(home), "module", "run", "decoys"]) == 1
    assert "host:decoys" in capsys.readouterr().err

    _grant(home, "decoys", "host:decoys", "findings:write")
    assert main(["--home", str(home), "module", "run", "decoys"]) == 0
    with WraithCore.open(home) as core:
        assert core.conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"] == 0

    path.write_text(DECOY_TEXT + "changed\n", encoding="utf-8")
    assert main(["--home", str(home), "module", "run", "decoys"]) == 0
    with WraithCore.open(home) as core:
        rows = core.conn.execute(
            "SELECT title, severity, evidence FROM findings"
        ).fetchall()
    assert len(rows) == 1
    assert rows[0]["severity"] == "high"
    assert "decoy changed" in rows[0]["title"]
    assert f"path: {path}" in rows[0]["evidence"]

    assert main(["--home", str(home), "module", "run", "decoys"]) == 0
    with WraithCore.open(home) as core:
        assert core.conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"] == 1

    path.unlink()
    assert main(["--home", str(home), "module", "run", "decoys"]) == 0
    with WraithCore.open(home) as core:
        titles = [
            row["title"]
            for row in core.conn.execute("SELECT title FROM findings ORDER BY id")
        ]
    assert len(titles) == 2
    assert "missing" in titles[1]

    assert main(["--home", str(home), "decoy", "remove", str(path)]) == 0
    assert any(action == "decoy.add" for action, _detail in _events(home))
    assert any(action == "decoy.remove" for action, _detail in _events(home))


def test_decoy_remove_refuses_a_changed_file(home, tmp_path):
    assert main(["--home", str(home), "init"]) == 0
    path = tmp_path / "canary.txt"
    assert main(["--home", str(home), "decoy", "add", str(path)]) == 0
    path.write_text("not the decoy\n", encoding="utf-8")
    assert main(["--home", str(home), "decoy", "remove", str(path)]) == 1
    assert path.is_file()
    with WraithCore.open(home) as core:
        row = core.conn.execute(
            "SELECT removed_at FROM decoys WHERE path = ?", (str(path),)
        ).fetchone()
    assert row["removed_at"] is None


def test_audit_detail_for_a_failed_hold_has_the_finding(home, tmp_path):
    assert main(["--home", str(home), "init"]) == 0
    _grant(home, "actions", "action:holdfile")
    missing = tmp_path / "gone.txt"
    with WraithCore.open(home) as core:
        with pytest.raises(WraithError, match="Nothing was moved"):
            perform(core, "holdfile", finding_id=2, path=missing, holding=tmp_path / "holding")
    assert any(
        action == "action.failed" and '"finding_id": 2' in detail
        for action, detail in _events(home)
    )
    payload = json.loads(
        next(detail for action, detail in _events(home) if action == "action.failed")
    )
    assert "password" not in payload
