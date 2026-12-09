import hashlib
import tarfile

import pytest

from wraith.cli import main
from wraith.core.lifecycle import WraithCore
from wraith.db.records import add_asset
from wraith.errors import WraithError
from wraith.secrets import VAULT_FILENAME, FileSecretStore
from wraith.vaultfmt import HEADER_LEN, open_sealed, read_header, seal

PASSPHRASE = "phrase-YELLOW-8811-boat"
OTHER = "phrase-OTHER-0000-boat"
SECRET_NAME = "laptop_key"
SECRET_VALUE = "secret-value-QQ-771"


def test_new_passphrase_must_be_12_characters_and_confirmed(home, monkeypatch, capsys):
    prompts: list[str] = []

    def short_prompt(prompt: str = "") -> str:
        prompts.append(prompt)
        return "short-pass"

    monkeypatch.setattr("wraith.passphrase.getpass.getpass", short_prompt)
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "secret", "init"]) == 1
    assert len(prompts) == 2
    assert "at least 12 characters" in capsys.readouterr().err
    assert not (home / "secrets" / VAULT_FILENAME).exists()

    prompts.clear()

    def mismatch(prompt: str = "") -> str:
        prompts.append(prompt)
        return "123456789012" if len(prompts) == 1 else "123456789013"

    monkeypatch.setattr("wraith.passphrase.getpass.getpass", mismatch)
    assert main(["--home", str(home), "secret", "init"]) == 1
    assert len(prompts) == 2
    assert "did not match" in capsys.readouterr().err
    assert not (home / "secrets" / VAULT_FILENAME).exists()

    with WraithCore.initialize(home) as core:
        with pytest.raises(WraithError, match="at least 12 characters"):
            core.init_vault("12345678901")
        core.init_vault("123456789012")
    assert (home / "secrets" / VAULT_FILENAME).is_file()


def test_round_trip_and_unique_nonce():
    first = seal(b"payload-one", PASSPHRASE)
    second = seal(b"payload-one", PASSPHRASE)
    assert open_sealed(first, PASSPHRASE) == b"payload-one"
    assert first != second
    left = read_header(first)
    right = read_header(second)
    assert left["nonce"] != right["nonce"]
    assert left["salt"] != right["salt"]
    assert left["version"] == 1
    assert left["n"] == 2**15
    assert left["r"] == 8
    assert left["p"] == 1
    assert len(left["salt"]) == 16
    assert len(left["nonce"]) == 12


def test_wrong_passphrase_and_tamper_return_nothing():
    blob = seal(b"payload-one", PASSPHRASE)
    with pytest.raises(WraithError, match="wrong passphrase") as wrong:
        open_sealed(blob, OTHER)
    assert "payload-one" not in str(wrong.value)
    assert PASSPHRASE not in str(wrong.value)

    flipped_header = bytearray(blob)
    flipped_header[HEADER_LEN - 1] ^= 0x01
    with pytest.raises(WraithError, match="wrong passphrase or the file was modified"):
        open_sealed(bytes(flipped_header), PASSPHRASE)

    flipped_body = bytearray(blob)
    flipped_body[-1] ^= 0x01
    with pytest.raises(WraithError, match="wrong passphrase or the file was modified"):
        open_sealed(bytes(flipped_body), PASSPHRASE)

    damaged = bytearray(blob)
    damaged[0] ^= 0x01
    with pytest.raises(WraithError, match="damaged"):
        open_sealed(bytes(damaged), PASSPHRASE)


def test_wrong_passphrase_does_not_change_the_vault(home):
    with WraithCore.initialize(home) as core:
        core.init_vault(PASSPHRASE)
        core.put_secret(SECRET_NAME, SECRET_VALUE, PASSPHRASE)
        path = home / "secrets" / VAULT_FILENAME
        before = path.read_bytes()
        with pytest.raises(WraithError, match="wrong passphrase"):
            core.put_secret(SECRET_NAME, "replacement-value-NO", OTHER)
        assert path.read_bytes() == before
        assert core.get_secret(SECRET_NAME, PASSPHRASE) == SECRET_VALUE
        store = FileSecretStore(path)
        assert store.get(SECRET_NAME, PASSPHRASE) == SECRET_VALUE


def test_backup_restore_round_trip(home, tmp_path):
    with WraithCore.initialize(home) as core:
        core.init_vault(PASSPHRASE)
        core.put_secret(SECRET_NAME, SECRET_VALUE, PASSPHRASE)
        add_asset(core.conn, name="laptop", kind="host", locator="local")
        report = core.export(tmp_path / "backups", encrypt=True, passphrase=PASSPHRASE)
    archive = tmp_path / "backups" / next(
        path.name for path in (tmp_path / "backups").iterdir() if path.name.endswith(".tar.enc")
    )
    assert str(archive) == report["archive"]
    checksum = (tmp_path / "backups" / f"{archive.name}.sha256").read_text(encoding="utf-8")
    assert checksum.split()[0] == hashlib.sha256(archive.read_bytes()).hexdigest()
    with pytest.raises(tarfile.TarError):
        tarfile.open(archive)
    raw = archive.read_bytes()
    assert PASSPHRASE.encode() not in raw
    assert SECRET_VALUE.encode() not in raw

    with WraithCore.open(home) as core:
        checked = core.verify_encrypted_backup(archive, PASSPHRASE)
        assert checked["valid"] is True
        restored = tmp_path / "restored"
        core.restore_encrypted_backup(archive, restored, PASSPHRASE)
    restored_vault = FileSecretStore(restored / "secrets" / VAULT_FILENAME)
    assert restored_vault.get(SECRET_NAME, PASSPHRASE) == SECRET_VALUE
    import sqlite3

    clone = sqlite3.connect(restored / "wraith.db")
    try:
        assert clone.execute("SELECT name FROM assets").fetchone()[0] == "laptop"
    finally:
        clone.close()

    with WraithCore.open(home) as core:
        with pytest.raises(WraithError, match="wrong passphrase"):
            core.restore_encrypted_backup(archive, tmp_path / "bad", OTHER)
    assert not (tmp_path / "bad").exists()

    tampered = bytearray(archive.read_bytes())
    tampered[-2] ^= 0x01
    archive.write_bytes(tampered)
    with WraithCore.open(home) as core:
        with pytest.raises(WraithError, match="checksum"):
            core.verify_encrypted_backup(archive, PASSPHRASE)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (tmp_path / "backups" / f"{archive.name}.sha256").write_text(
        f"{digest}  {archive.name}\n", encoding="utf-8"
    )
    with WraithCore.open(home) as core:
        with pytest.raises(WraithError, match="wrong passphrase or the file was modified"):
            core.verify_encrypted_backup(archive, PASSPHRASE)


def test_secrets_do_not_land_in_logs_config_or_audit(home, monkeypatch, capsys):
    answers = iter(
        [
            PASSPHRASE,
            PASSPHRASE,
            SECRET_VALUE,
            PASSPHRASE,
            PASSPHRASE,
        ]
    )
    monkeypatch.setattr(
        "wraith.passphrase.getpass.getpass", lambda prompt="": next(answers)
    )
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "secret", "init"]) == 0
    assert main(["--home", str(home), "secret", "set", SECRET_NAME]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "secret", "get", SECRET_NAME]) == 0
    assert capsys.readouterr().out.strip() == SECRET_VALUE

    blob = (home / "config.json").read_bytes()
    blob += (home / "logs" / "wraith.log").read_bytes()
    blob += (home / "wraith.db").read_bytes()
    assert PASSPHRASE.encode() not in blob
    assert SECRET_VALUE.encode() not in blob

    with WraithCore.open(home) as core:
        rows = core.conn.execute("SELECT action, target, detail FROM events").fetchall()
    actions = {row["action"] for row in rows}
    assert {"secret.init", "secret.set", "secret.get"} <= actions
    for row in rows:
        assert SECRET_VALUE not in row["detail"]
        assert PASSPHRASE not in row["detail"]
        assert PASSPHRASE not in row["target"]
