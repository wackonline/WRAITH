"""AES-256-GCM file format for the secrets vault and encrypted backups.

The key is derived with hashlib.scrypt. Parameters are fixed so a modified
header cannot ask this process for a multi-gigabyte derivation. OpenSSL's
scrypt limit is a few kilobytes above the 32 MiB working set, so maxmem is
that working set plus 4 KiB. The passphrase and the key are not written,
logged, or returned.
"""

from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

from wraith.errors import WraithError

MAGIC = b"WENC"
VERSION = 1
SALT_LEN = 16
NONCE_LEN = 12
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LEN = 32
# 128 * N * r * p is the scrypt working set (32 MiB). OpenSSL rejects a
# maxmem equal to that size; 4 KiB of headroom stays on the same order.
SCRYPT_MAXMEM = 128 * SCRYPT_N * SCRYPT_R * SCRYPT_P + 4096
_HEADER = struct.Struct(">4sBIII")
HEADER_LEN = _HEADER.size + SALT_LEN + NONCE_LEN


def _derive(passphrase: str, salt: bytes) -> bytes:
    try:
        return hashlib.scrypt(
            passphrase.encode("utf-8"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            maxmem=SCRYPT_MAXMEM,
            dklen=KEY_LEN,
        )
    except (ValueError, MemoryError) as exc:
        raise WraithError("scrypt could not derive a key") from exc


def _wipe(key: bytes) -> None:
    # bytes are immutable. Overwrite a copy so the derived key is not the
    # only form left on the heap from this function. The original bytes
    # object is discarded by the caller.
    buf = bytearray(key)
    for index in range(len(buf)):
        buf[index] = 0


def seal(plaintext: bytes, passphrase: str) -> bytes:
    """Encrypt plaintext. Each call uses a new salt and a new nonce."""
    if not isinstance(passphrase, str) or passphrase == "":
        raise WraithError("passphrase is empty. Nothing was stored.")
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    prefix = _HEADER.pack(MAGIC, VERSION, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    header = prefix + salt + nonce
    key = _derive(passphrase, salt)
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        ciphertext = AESGCM(key).encrypt(nonce, plaintext, header)
    finally:
        _wipe(key)
    return header + ciphertext


def open_sealed(blob: bytes, passphrase: str) -> bytes:
    """Decrypt blob. A wrong passphrase or a modified file raises WraithError.

    The function returns the full plaintext or raises. It does not return a
    partial buffer.
    """
    if not isinstance(passphrase, str) or passphrase == "":
        raise WraithError("passphrase is empty. Nothing was read.")
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < HEADER_LEN + 16:
        raise WraithError("encrypted file is damaged")
    header = bytes(blob[:HEADER_LEN])
    body = bytes(blob[HEADER_LEN:])
    try:
        magic, version, n_cost, r_cost, p_cost = _HEADER.unpack(header[: _HEADER.size])
    except struct.error as exc:
        raise WraithError("encrypted file is damaged") from exc
    if magic != MAGIC or version != VERSION:
        raise WraithError("encrypted file is damaged")
    if (n_cost, r_cost, p_cost) != (SCRYPT_N, SCRYPT_R, SCRYPT_P):
        raise WraithError(
            "encrypted file scrypt parameters are not the ones this build accepts"
        )
    salt = header[_HEADER.size : _HEADER.size + SALT_LEN]
    nonce = header[_HEADER.size + SALT_LEN :]
    key = _derive(passphrase, salt)
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return AESGCM(key).decrypt(nonce, body, header)
    except InvalidTag as exc:
        raise WraithError("wrong passphrase or the file was modified") from exc
    finally:
        _wipe(key)


def read_header(blob: bytes) -> dict[str, bytes | int]:
    """Return public header fields. This does not derive a key."""
    if len(blob) < HEADER_LEN:
        raise WraithError("encrypted file is damaged")
    try:
        magic, version, n_cost, r_cost, p_cost = _HEADER.unpack(blob[: _HEADER.size])
    except struct.error as exc:
        raise WraithError("encrypted file is damaged") from exc
    if magic != MAGIC:
        raise WraithError("encrypted file is damaged")
    start = _HEADER.size
    salt = blob[start : start + SALT_LEN]
    nonce = blob[start + SALT_LEN : start + SALT_LEN + NONCE_LEN]
    return {
        "version": version,
        "n": n_cost,
        "r": r_cost,
        "p": p_cost,
        "salt": salt,
        "nonce": nonce,
    }


def atomic_write(path: Path, data: bytes) -> None:
    """Replace path with data. A failed write leaves the previous file in place."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(temporary, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise WraithError("encrypted file could not be written")
            view = view[written:]
        os.fsync(fd)
    except Exception:
        os.close(fd)
        temporary.unlink(missing_ok=True)
        raise
    os.close(fd)
    if os.name == "posix":
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
    os.replace(temporary, path)
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
