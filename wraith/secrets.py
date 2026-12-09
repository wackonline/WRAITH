"""Secrets stay in an encrypted file, or nowhere.

The default store refuses every call. After `wraith secret init`, values live
in secrets/vault.bin under AES-256-GCM. The passphrase is an argument to each
call. It is not stored on this object.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from wraith.errors import WraithError
from wraith.passphrase import check_new_passphrase
from wraith.vaulttext import README_TEXT, VAULT_FILENAME

_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_VALUE_LIMIT = 8192

_REFUSAL = (
    "no secret backend is configured. Run: wraith secret init. "
    "Nothing was read, stored, or deleted."
)


class SecretStore:
    """Unconfigured store. Every operation refuses, and nothing is persisted."""

    backend = "unavailable"

    def get(self, name: str, passphrase: str = "") -> str:
        del name, passphrase
        raise WraithError(_REFUSAL)

    def put(self, name: str, value: str, passphrase: str = "") -> None:
        del name, value, passphrase
        raise WraithError(_REFUSAL)

    def delete(self, name: str, passphrase: str = "") -> None:
        del name, passphrase
        raise WraithError(_REFUSAL)


def _check_name(name: str) -> str:
    if not isinstance(name, str) or _NAME.fullmatch(name) is None:
        raise WraithError(
            "secret name must be a letter followed by letters, digits, '.', '_' or '-'"
        )
    return name


def _check_value(value: str) -> str:
    if not isinstance(value, str) or value == "":
        raise WraithError("secret value is empty. Nothing was stored.")
    if len(value) > _VALUE_LIMIT or "\x00" in value:
        raise WraithError("secret value was refused. Nothing was stored.")
    return value


def _payload(entries: dict[str, str]) -> bytes:
    return json.dumps(
        {"version": 1, "entries": entries},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _entries_from_blob(blob: bytes, passphrase: str) -> dict[str, str]:
    from wraith.vaultfmt import open_sealed

    try:
        raw = open_sealed(blob, passphrase)
        data = json.loads(raw.decode("utf-8"))
    except WraithError:
        raise
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise WraithError("secrets vault is damaged") from exc
    if not isinstance(data, dict) or data.get("version") != 1:
        raise WraithError("secrets vault is damaged")
    entries = data.get("entries")
    if not isinstance(entries, dict) or not all(
        isinstance(key, str) and isinstance(item, str) for key, item in entries.items()
    ):
        raise WraithError("secrets vault is damaged")
    return dict(entries)


class FileSecretStore:
    """Encrypted vault. A failed passphrase leaves the file unchanged."""

    backend = "file"

    def __init__(self, path: Path) -> None:
        self.path = path

    def create(self, passphrase: str) -> None:
        from wraith.vaultfmt import atomic_write, seal

        check_new_passphrase(passphrase)
        if self.path.exists():
            raise WraithError("secrets vault already exists. Nothing was changed.")
        atomic_write(self.path, seal(_payload({}), passphrase))

    def _load(self, passphrase: str) -> dict[str, str]:
        if not self.path.is_file():
            raise WraithError("secrets vault does not exist. Run: wraith secret init")
        return _entries_from_blob(self.path.read_bytes(), passphrase)

    def unlock(self, passphrase: str) -> None:
        """Check the passphrase. The entries are not returned or logged."""
        self._load(passphrase)

    def get(self, name: str, passphrase: str) -> str:
        name = _check_name(name)
        entries = self._load(passphrase)
        if name not in entries:
            raise WraithError(f"no secret named {name}")
        return entries[name]

    def put(self, name: str, value: str, passphrase: str) -> None:
        from wraith.vaultfmt import atomic_write, seal

        name = _check_name(name)
        value = _check_value(value)
        entries = self._load(passphrase)
        entries[name] = value
        atomic_write(self.path, seal(_payload(entries), passphrase))

    def delete(self, name: str, passphrase: str) -> None:
        from wraith.vaultfmt import atomic_write, seal

        name = _check_name(name)
        entries = self._load(passphrase)
        if name not in entries:
            raise WraithError(f"no secret named {name}")
        del entries[name]
        atomic_write(self.path, seal(_payload(entries), passphrase))


def open_store(home: Path, backend: str) -> SecretStore | FileSecretStore:
    if backend == "file":
        return FileSecretStore(home / "secrets" / VAULT_FILENAME)
    if backend == "unavailable":
        return SecretStore()
    raise WraithError("secrets backend is not available")
