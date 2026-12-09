import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from wraith.cli import main
from wraith.core.lifecycle import WraithCore
from wraith.db.records import add_finding
from wraith.errors import WraithError


def test_init_status_and_second_init_keeps_owner(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    first = capsys.readouterr().out
    assert "initialized" in first
    assert main(["--home", str(home), "init", "--owner", "Someone Else"]) == 0
    second = capsys.readouterr().out
    assert "already initialized" in second
    config = json.loads((home / "config.json").read_text(encoding="utf-8"))
    assert config["owner"] == "OPERATOR"
    assert config["permissions"] == {}
    assert config["secrets"]["backend"] == "unavailable"
    assert config["backup"]["encryption"] == "none"
    assert main(["--home", str(home), "--json", "status"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "0.1.0"
    assert payload["daemon"] is False
    assert payload["plaintext_backups"] is True
    assert payload["audit_valid"] is True
    assert payload["assets"] == 0
    assert payload["schema_version"] == 8


def test_posix_modes(home):
    if os.name != "posix":
        pytest.skip("POSIX modes")
    assert main(["--home", str(home), "init"]) == 0
    assert stat.S_IMODE((home).stat().st_mode) == 0o700
    assert stat.S_IMODE((home / "config.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((home / "wraith.db").stat().st_mode) == 0o600
    assert stat.S_IMODE((home / "logs" / "wraith.log").stat().st_mode) == 0o600


def test_assets_and_findings(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "--home",
                str(home),
                "asset",
                "add",
                "--name",
                "laptop",
                "--kind",
                "host",
                "--locator",
                "local",
                "--description",
                "Owner laptop",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--home",
                str(home),
                "asset",
                "add",
                "--name",
                "wraith-drive",
                "--kind",
                "disk",
                "--locator",
                "external",
            ]
        )
        == 0
    )
    assert main(["--home", str(home), "asset", "add", "--name", "laptop", "--kind", "host"]) == 1
    capsys.readouterr()
    listed = main(["--home", str(home), "--json", "asset", "list"])
    assert listed == 0
    payload = json.loads(capsys.readouterr().out)
    assert [item["name"] for item in payload["assets"]] == ["laptop", "wraith-drive"]
    assert all(item["authorized"] is True for item in payload["assets"])

    assert main(["--home", str(home), "finding", "list"]) == 0
    assert "no findings" in capsys.readouterr().out
    with WraithCore.open(home) as core:
        add_finding(
            core.conn,
            title="sample",
            severity="low",
            disposition="verified",
            evidence="owner confirmed",
            asset_id=1,
        )
    assert main(["--home", str(home), "finding", "list", "--disposition", "verified"]) == 0
    assert "sample" in capsys.readouterr().out
    assert main(["--home", str(home), "finding", "list", "--disposition", "speculative"]) == 0
    assert "no findings" in capsys.readouterr().out

    assert main(["--home", str(home), "asset", "remove", "laptop"]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "asset", "list"]) == 0
    remaining = capsys.readouterr().out
    assert "laptop" not in remaining
    assert "wraith-drive" in remaining
    assert main(["--home", str(home), "asset", "list", "--all"]) == 0
    assert "laptop" in capsys.readouterr().out
    assert main(
        ["--home", str(home), "asset", "add", "--name", "laptop", "--kind", "host"]
    ) == 0


def test_secret_locator_is_not_stored(home):
    token = "ghp_" + ("a" * 20)
    assert main(["--home", str(home), "init"]) == 0
    code = main(
        [
            "--home",
            str(home),
            "asset",
            "add",
            "--name",
            "notes",
            "--kind",
            "file",
            "--locator",
            token,
        ]
    )
    assert code == 1
    blob = (home / "wraith.db").read_bytes() + (home / "config.json").read_bytes()
    log = home / "logs" / "wraith.log"
    if log.exists():
        blob += log.read_bytes()
    assert token.encode() not in blob
    with WraithCore.open(home) as core:
        with pytest.raises(WraithError):
            core.secrets.put("github", token)
    blob = (home / "wraith.db").read_bytes() + (home / "config.json").read_bytes()
    assert token.encode() not in blob


def test_log_tail_and_redaction(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    with WraithCore.open(home) as core:
        from wraith.logging import get_logger

        get_logger().info("Authorization: Bearer abcdefghijklmnop")
        core.close()
    assert main(["--home", str(home), "log", "tail", "--lines", "20"]) == 0
    output = capsys.readouterr().out
    assert "data directory initialized" in output
    assert "abcdefghijklmnop" not in output
    assert "[REDACTED]" in output
    text = (home / "logs" / "wraith.log").read_text(encoding="utf-8")
    assert "abcdefghijklmnop" not in text


def test_module_list_and_self_check(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "module", "list"]) == 0
    listed = capsys.readouterr().out
    assert "self_check" in listed
    assert "granted: (none)" in listed
    assert main(["--home", str(home), "module", "grant", "self_check", "self:read"]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "module", "run", "self_check"]) == 0
    report = capsys.readouterr().out
    assert "rss_raw:" in report
    assert "data_dir_mode: 0700" in report or os.name != "posix"
    assert "others_have_access:" in report


def test_audit_verify_happy_path(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "audit", "verify"]) == 0
    output = capsys.readouterr().out
    assert "valid: yes" in output
    assert "head:" in output


def test_shutdown(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "shutdown"]) == 0
    assert "shutdown recorded" in capsys.readouterr().out
    assert main(["--home", str(home), "audit", "verify"]) == 0


def test_backup_export_round_trip(home, tmp_path, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "--home",
                str(home),
                "asset",
                "add",
                "--name",
                "laptop",
                "--kind",
                "host",
                "--locator",
                "local",
            ]
        )
        == 0
    )
    capsys.readouterr()
    dest = tmp_path / "backups"
    refused = tmp_path / "should-not-exist"
    assert (
        main(
            [
                "--home",
                str(home),
                "backup",
                "export",
                "--to",
                str(refused),
                "--encrypt",
            ]
        )
        == 1
    )
    assert not refused.exists()
    assert "Phase 2" in capsys.readouterr().err
    assert main(["--home", str(home), "backup", "export", "--to", str(dest)]) == 0
    report = capsys.readouterr().out
    assert "plaintext: yes" in report
    assert "encryption: none" in report
    archives = list(dest.glob("*.tar"))
    assert len(archives) == 1
    archive = archives[0]
    checksum_file = dest / f"{archive.name}.sha256"
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert checksum_file.read_text(encoding="utf-8").split()[0] == digest
    with tarfile.open(archive, "r") as tar:
        manifest = json.loads(tar.extractfile("manifest.json").read().decode("utf-8"))
        db_member = tar.extractfile("wraith.db")
        assert db_member is not None
        snapshot = tmp_path / "snapshot.db"
        snapshot.write_bytes(db_member.read())
    assert manifest["encryption"]["algorithm"] == "none"
    assert manifest["encryption"]["plaintext"] is True
    assert "config.json" in manifest["files"]
    clone = sqlite3.connect(snapshot)
    try:
        name = clone.execute("SELECT name FROM assets").fetchone()[0]
    finally:
        clone.close()
    assert name == "laptop"
    inside = home / "nested"
    assert main(["--home", str(home), "backup", "export", "--to", str(inside)]) == 1


def test_uninitialized_commands_fail(home, capsys):
    assert main(["--home", str(home), "status"]) == 1
    assert "not initialized" in capsys.readouterr().err


def test_module_entry_point_respects_home_flag(home, tmp_path):
    other = tmp_path / "other-home"
    env = os.environ.copy()
    env["WRAITH_HOME"] = str(other)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    repo = Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        [sys.executable, "-m", "wraith", "--home", str(home), "init"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert (home / "config.json").is_file()
    assert not (other / "config.json").exists()
