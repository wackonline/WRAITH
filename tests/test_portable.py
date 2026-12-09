"""Portable folder: relative data dir, launchers, and a copied vault."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

from wraith.backup import export_backup, verify_backup
from wraith.cli import main
from wraith.core.lifecycle import WraithCore
from wraith.monitor.hashing import resolve_configured_path
from wraith.secrets import VAULT_FILENAME, FileSecretStore

PASSPHRASE = "phrase-YELLOW-8811-boat"
SECRET_NAME = "laptop_key"
SECRET_VALUE = "secret-value-QQ-771"


def test_portable_folder_moves_and_keeps_the_vault(home, tmp_path):
    with WraithCore.initialize(home) as core:
        core.init_vault(PASSPHRASE)
        core.put_secret(SECRET_NAME, SECRET_VALUE, PASSPHRASE)
        backup_dir = tmp_path / "backups"
        report = export_backup(
            home=core.home,
            conn=core.conn,
            destination=backup_dir,
            algorithm=core.config.backup_encryption,
            encrypt_requested=False,
            passphrase=PASSPHRASE,
        )
        archive = Path(str(report["archive"]))
        digest = archive.read_bytes()
        vault_before = (home / "secrets" / VAULT_FILENAME).read_bytes()

    dest = tmp_path / "portable-src"
    assert main(["--home", str(home), "portable", "make", str(dest)]) == 0
    assert archive.read_bytes() == digest
    verified = verify_backup(archive=archive, passphrase=PASSPHRASE)
    assert verified["valid"] is True

    copied_vault = dest / "data" / "secrets" / VAULT_FILENAME
    assert copied_vault.read_bytes() == vault_before
    store = FileSecretStore(copied_vault)
    assert store.get(SECRET_NAME, PASSPHRASE) == SECRET_VALUE
    copied_config = (dest / "data" / "config.json").read_text(encoding="utf-8")
    assert PASSPHRASE not in copied_config
    assert SECRET_VALUE not in copied_config

    marker = (dest / ".wraith-portable").read_text(encoding="utf-8")
    assert marker.strip() == "data"
    assert not Path(marker.strip()).is_absolute()
    cmd = (dest / "wraith.cmd").read_text(encoding="utf-8")
    ps1 = (dest / "wraith.ps1").read_text(encoding="utf-8")
    assert "%~dp0" in cmd
    assert "%ROOT%\\data" in cmd
    assert "$PSScriptRoot" in ps1
    assert 'Join-Path $Root "data"' in ps1
    assert str(dest) not in cmd
    assert str(dest) not in ps1
    assert (dest / "wraith" / "__main__.py").is_file()
    assert (dest / "pyproject.toml").is_file()

    assert (home / "secrets" / VAULT_FILENAME).read_bytes() == vault_before
    assert SECRET_VALUE.encode() not in copied_vault.read_bytes()
    assert PASSPHRASE.encode() not in copied_vault.read_bytes()

    moved = tmp_path / "other-drive" / "wraith-copy"
    moved.parent.mkdir(parents=True)
    shutil.move(str(dest), str(moved))
    env = os.environ.copy()
    env.pop("WRAITH_HOME", None)
    env["PYTHONPATH"] = str(moved)
    status = subprocess.run(
        [sys.executable, "-m", "wraith", "status"],
        cwd=moved,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert status.returncode == 0, status.stderr
    assert str((moved / "data").resolve()) in status.stdout
    assert str(dest) not in status.stdout

    env["WRAITH_HOME"] = str(tmp_path / "missing-home")
    overridden = subprocess.run(
        [sys.executable, "-m", "wraith", "status"],
        cwd=moved,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert overridden.returncode == 1
    assert "not initialized" in overridden.stderr

    flagged = os.environ.copy()
    flagged.pop("WRAITH_HOME", None)
    flagged["PYTHONPATH"] = str(moved)
    other = tmp_path / "flagged-home"
    explicit = subprocess.run(
        [sys.executable, "-m", "wraith", "--home", str(other), "init"],
        cwd=moved,
        env=flagged,
        capture_output=True,
        text=True,
        check=False,
    )
    assert explicit.returncode == 0, explicit.stderr
    assert (other / "config.json").is_file()
    assert (moved / "data" / "config.json").is_file()


def test_portable_refuses_unsafe_destinations(home, tmp_path, capsys):
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    inside = home / "nested"
    assert main(["--home", str(home), "portable", "make", str(inside)]) == 1
    assert "outside the data directory" in capsys.readouterr().err
    assert not inside.exists()
    busy = tmp_path / "busy"
    busy.mkdir()
    (busy / "keep.txt").write_text("keep\n", encoding="utf-8")
    assert main(["--home", str(home), "portable", "make", str(busy)]) == 1
    assert "not empty" in capsys.readouterr().err
    assert (busy / "keep.txt").is_file()


def test_relative_watch_path_follows_the_portable_root(tmp_path, monkeypatch):
    root = tmp_path / "folder"
    root.mkdir()
    monkeypatch.setattr("wraith.monitor.hashing.portable_root", lambda: root)
    resolved = resolve_configured_path("code/app.py", home=tmp_path / "data")
    assert resolved == Path(os.path.abspath(root / "code" / "app.py"))
    monkeypatch.setattr("wraith.monitor.hashing.portable_root", lambda: None)
    home = tmp_path / "data"
    fallback = resolve_configured_path("code/app.py", home=home)
    assert fallback == Path(os.path.abspath(home / "code" / "app.py"))
