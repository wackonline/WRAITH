"""Backup archive plus checksum.

An unconfigured data directory still exports a plaintext tar. After
`wraith secret init`, export writes an AES-256-GCM file (`.tar.enc`) with
its own salt and nonce. The SHA-256 file is the hash of the bytes on disk.
The passphrase is not written into the archive, the checksum, or the manifest.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
from pathlib import Path

from wraith import __version__
from wraith.db.audit import verify_chain
from wraith.db.connection import DB_FILENAME
from wraith.errors import WraithError
from wraith.timeutil import utc_now, utc_stamp
from wraith.vaulttext import VAULT_FILENAME

ALGORITHM = "aes-256-gcm"
_PLAINTEXT_REFUSAL = (
    "encrypted backup is a Phase 2 feature. "
    "Refusing to write an archive labeled as encrypted. "
    "Run without --encrypt while backup encryption is 'none' "
    "to write a plaintext tar and a sha256 checksum."
)


def _chmod_private(path: Path) -> None:
    if os.name != "posix":
        return
    try:
        os.chmod(path, 0o600)
    except OSError:
        return


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _owner_only(info: tarfile.TarInfo) -> tarfile.TarInfo:
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    return info


def _snapshot(conn: sqlite3.Connection, destination: Path) -> None:
    clone = sqlite3.connect(destination)
    try:
        conn.backup(clone)
    finally:
        clone.close()


def _secret_names(home: Path) -> list[str]:
    secrets = home / "secrets"
    if not secrets.is_dir():
        return []
    return sorted(path.name for path in secrets.iterdir())


def _refuse_unexpected_secret_files(home: Path, *, encrypted: bool) -> None:
    allowed = {"README.txt", VAULT_FILENAME} if encrypted else {"README.txt"}
    extra = [name for name in _secret_names(home) if name not in allowed]
    if not extra:
        return
    if encrypted:
        raise WraithError(
            f"secrets directory has {len(extra)} unexpected file(s). "
            "The encrypted export will not pack them."
        )
    raise WraithError(
        f"secrets directory has {len(extra)} file(s) besides README.txt. "
        "A plaintext export will not pack them. "
        "Remove them, or run: wraith secret init"
    )


def _archive_path(destination: Path, *, encrypted: bool) -> Path:
    suffix = ".tar.enc" if encrypted else ".tar"
    if destination.name.endswith(suffix):
        if destination.exists():
            raise WraithError(f"backup already exists: {destination}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        return destination
    if destination.suffix:
        kind = "a path ending in .tar.enc" if encrypted else "a path ending in .tar"
        raise WraithError(
            f"pass a directory, or {kind}. "
            + (
                "Encrypted backups are not tar files."
                if encrypted
                else "This build writes an uncompressed tar when encryption is none."
            )
        )
    destination.mkdir(parents=True, exist_ok=True)
    archive = destination / f"wraith-backup-{utc_stamp()}{suffix}"
    if archive.exists():
        raise WraithError(f"backup already exists: {archive}")
    return archive


def _outside_home(home: Path, destination: Path) -> None:
    home = home.resolve()
    destination = destination.expanduser().resolve()
    if destination == home or home in destination.parents:
        raise WraithError("refusing to write a backup inside the data directory")


def _build_archive(
    *,
    home: Path,
    conn: sqlite3.Connection,
    encrypted: bool,
) -> tuple[bytes, bool, str]:
    import tarfile

    valid, _message, head = verify_chain(conn)
    log_dir = home / "logs"
    log_files = []
    if log_dir.is_dir():
        log_files = sorted(
            path.name
            for path in log_dir.iterdir()
            if path.is_file() and path.name.startswith("wraith.log")
        )
    files = ["manifest.json", "config.json", DB_FILENAME]
    files.extend(f"logs/{name}" for name in log_files)
    readme = home / "secrets" / "README.txt"
    vault = home / "secrets" / VAULT_FILENAME
    if readme.is_file():
        files.append("secrets/README.txt")
    if encrypted and vault.is_file():
        files.append(f"secrets/{VAULT_FILENAME}")
    manifest = {
        "product": "wraith",
        "version": __version__,
        "created_at": utc_now(),
        "encryption": {
            "algorithm": ALGORITHM if encrypted else "none",
            "plaintext": not encrypted,
        },
        "audit_valid": valid,
        "audit_head": head,
        "files": files,
    }
    with tempfile.TemporaryDirectory(prefix="wraith-backup-") as temp_name:
        temp = Path(temp_name)
        snapshot = temp / DB_FILENAME
        _snapshot(conn, snapshot)
        manifest_path = temp / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        tar_path = temp / "archive.tar"
        with tarfile.open(tar_path, "w") as tar:
            tar.add(manifest_path, arcname="manifest.json", filter=_owner_only)
            tar.add(home / "config.json", arcname="config.json", filter=_owner_only)
            tar.add(snapshot, arcname=DB_FILENAME, filter=_owner_only)
            for name in log_files:
                tar.add(log_dir / name, arcname=f"logs/{name}", filter=_owner_only)
            if readme.is_file():
                tar.add(readme, arcname="secrets/README.txt", filter=_owner_only)
            if encrypted and vault.is_file():
                tar.add(vault, arcname=f"secrets/{VAULT_FILENAME}", filter=_owner_only)
        payload = tar_path.read_bytes()
    return payload, valid, head


def _write_checksum(archive: Path) -> tuple[Path, str]:
    digest = _sha256_file(archive)
    checksum_path = archive.with_name(archive.name + ".sha256")
    checksum_path.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    _chmod_private(archive)
    _chmod_private(checksum_path)
    return checksum_path, digest


def _check_checksum(archive: Path) -> str:
    checksum_path = archive.with_name(archive.name + ".sha256")
    if not checksum_path.is_file():
        raise WraithError("checksum file is missing")
    field = checksum_path.read_text(encoding="utf-8").split()
    if not field or len(field[0]) != 64:
        raise WraithError("checksum file is damaged")
    actual = _sha256_file(archive)
    if field[0] != actual:
        raise WraithError("checksum does not match the archive")
    return actual


def export_backup(
    *,
    home: Path,
    conn: sqlite3.Connection,
    destination: Path,
    algorithm: str,
    encrypt_requested: bool,
    passphrase: str | None = None,
) -> dict[str, str | bool]:
    """Write an archive and a sha256 checksum of the stored bytes."""
    home = home.resolve()
    destination = destination.expanduser().resolve()
    if algorithm == "none":
        if encrypt_requested:
            raise WraithError(_PLAINTEXT_REFUSAL)
        encrypted = False
    elif algorithm == ALGORITHM:
        if not passphrase:
            raise WraithError(
                "a passphrase is required to encrypt the backup. Nothing was written."
            )
        encrypted = True
    else:
        raise WraithError(
            f"backup encryption {algorithm!r} is not available. Nothing was written."
        )
    _outside_home(home, destination)
    _refuse_unexpected_secret_files(home, encrypted=encrypted)
    archive = _archive_path(destination, encrypted=encrypted)
    _outside_home(home, archive)
    checksum_path = archive.with_name(archive.name + ".sha256")
    try:
        payload, valid, head = _build_archive(home=home, conn=conn, encrypted=encrypted)
        if encrypted:
            from wraith.vaultfmt import seal

            stored = seal(payload, passphrase or "")
        else:
            stored = payload
        archive.write_bytes(stored)
        checksum_path_written, digest = _write_checksum(archive)
    except Exception:
        archive.unlink(missing_ok=True)
        checksum_path.unlink(missing_ok=True)
        raise
    return {
        "archive": str(archive),
        "checksum": str(checksum_path_written),
        "sha256": digest,
        "encryption": ALGORITHM if encrypted else "none",
        "plaintext": not encrypted,
        "audit_valid": valid,
        "audit_head": head,
    }


def _decrypt_archive(archive: Path, passphrase: str) -> tuple[bytes, str]:
    digest = _check_checksum(archive)
    try:
        blob = archive.read_bytes()
    except OSError as exc:
        raise WraithError("backup archive is not readable") from exc
    from wraith.vaultfmt import open_sealed

    plaintext = open_sealed(blob, passphrase)
    return plaintext, digest


def _open_tar(payload: bytes) -> tarfile.TarFile:
    import tarfile

    try:
        return tarfile.open(fileobj=io.BytesIO(payload), mode="r")
    except tarfile.TarError as exc:
        raise WraithError("decrypted backup is not an archive") from exc


def verify_backup(*, archive: Path, passphrase: str) -> dict[str, str | int | bool]:
    """Check the sha256 of the stored file, then authenticate and decrypt it."""
    archive = archive.expanduser().resolve()
    payload, digest = _decrypt_archive(archive, passphrase)
    with _open_tar(payload) as tar:
        members = [name for name in tar.getnames() if name != ""]
    return {
        "archive": str(archive),
        "sha256": digest,
        "encryption": ALGORITHM,
        "plaintext": False,
        "members": len(members),
        "valid": True,
    }


def restore_backup(*, archive: Path, destination: Path, passphrase: str) -> dict[str, str | bool]:
    """Decrypt a backup into a new directory. A failure leaves no partial tree."""
    archive = archive.expanduser().resolve()
    destination = destination.expanduser().resolve()
    if destination.exists():
        raise WraithError("restore destination already exists. Nothing was written.")
    if destination == archive or archive in destination.parents:
        raise WraithError("refusing to restore into the archive path")
    payload, digest = _decrypt_archive(archive, passphrase)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".restore-tmp")
    if temporary.exists():
        raise WraithError("a restore temporary directory is already present")
    try:
        temporary.mkdir()
        with _open_tar(payload) as tar:
            try:
                tar.extractall(temporary, filter="data")
            except TypeError:
                tar.extractall(temporary)
        os.replace(temporary, destination)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        destination.unlink(missing_ok=True) if destination.is_file() else None
        if destination.is_dir() and not any(destination.iterdir()):
            destination.rmdir()
        raise
    return {
        "archive": str(archive),
        "restored_to": str(destination),
        "sha256": digest,
        "encryption": ALGORITHM,
        "plaintext": False,
    }
