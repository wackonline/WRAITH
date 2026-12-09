"""Process lifecycle for one data directory: init, open, status, shutdown."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from dataclasses import dataclass, replace
from pathlib import Path

from wraith import __version__
from wraith.config import Config, load_config, save_config
from wraith.core.permissions import missing_permissions
from wraith.core.registry import get_module, registered_modules
from wraith.db import immediate
from wraith.db.audit import append_event, event_count, verify_chain
from wraith.db.baselines import load_baseline, replace_baseline
from wraith.db.connection import connect, database_path
from wraith.db.migrate import current_version, migrate
from wraith.db.records import (
    add_finding,
    count_rows,
    finish_module_run,
    start_module_run,
)
from wraith.monitor.process import monitor_is_running
from wraith.errors import WraithError
from wraith.logging import close_logging, get_logger, log_path, setup_logging
from wraith.modules import load_builtin
from wraith.modules.base import ModuleResult
from wraith.redact import redact
from wraith.passphrase import check_new_passphrase


def _tighten_dir(path: Path) -> None:
    if os.name != "posix":
        return
    try:
        os.chmod(path, 0o700)
    except OSError:
        # Some filesystems (exFAT, for example) have no Unix mode bits.
        return


def _tighten_file(path: Path) -> None:
    if os.name != "posix" or not path.exists():
        return
    try:
        os.chmod(path, 0o600)
    except OSError:
        return


def _directory_bytes(path: Path) -> int:
    total = 0
    if not path.exists():
        return 0
    for dirpath, _dirnames, filenames in os.walk(path):
        for name in filenames:
            file_path = Path(dirpath) / name
            try:
                info = file_path.lstat()
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
    return total


def _others_warning(path: Path, label: str) -> str | None:
    if os.name != "posix" or not path.exists():
        return None
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        return f"{label} mode is {mode:04o}; owner-only mode is expected"
    return None


_CHECK_PERMISSION = {
    "files": "host:files",
    "startup": "host:startup",
    "network": "host:network",
    "logins": "host:logins",
    "antivirus": "host:antivirus",
    "decoys": "host:decoys",
    "processes": "host:processes",
    "connections": "host:connections",
    "integrity": "host:integrity",
}


@dataclass
class RunContext:
    """Capabilities handed to a module. Each method checks the grant again.

    The database connection stays on this object. A module does not receive it.
    """

    granted: frozenset[str]
    _home: Path
    _conn: sqlite3.Connection

    def require(self, permission: str) -> None:
        if permission not in self.granted:
            raise WraithError(f"module is missing permission {permission}")

    def data_dir(self) -> Path:
        self.require("self:read")
        return self._home

    def log(self, message: str) -> None:
        get_logger().info("%s", message)

    def _require_check(self, check_name: str) -> None:
        permission = _CHECK_PERMISSION.get(check_name)
        if permission is None:
            raise WraithError("unknown monitor check")
        self.require(permission)

    def record_finding(
        self,
        *,
        title: str,
        summary: str,
        severity: str,
        evidence: str,
        source_module: str,
    ) -> int:
        self.require("findings:write")
        return add_finding(
            self._conn,
            title=title,
            summary=summary,
            severity=severity,
            disposition="verified",
            evidence=evidence,
            source_module=source_module,
            actor=source_module,
        )

    def baseline(self, check_name: str) -> tuple[bool, dict[str, str]]:
        self._require_check(check_name)
        return load_baseline(self._conn, check_name)

    def save_baseline(self, check_name: str, items: dict[str, str]) -> None:
        self._require_check(check_name)
        replace_baseline(self._conn, check_name, items)

    def monitor_paths(self) -> tuple[str, ...]:
        self.require("host:files")
        return load_config(self._home / "config.json").monitor_paths

    def monitor_home(self) -> Path:
        if not (set(_CHECK_PERMISSION.values()) & set(self.granted)):
            raise WraithError("module is missing permission to read the data directory")
        return self._home

    def decoy_records(self) -> list[dict]:
        self.require("host:decoys")
        from wraith.decoys import list_decoys

        return list_decoys(self._conn)

    def process_allow(self) -> dict:
        self.require("host:processes")
        cfg = load_config(self._home / "config.json")
        return {
            "paths": cfg.process_allow_paths,
            "prefixes": cfg.process_allow_prefixes,
            "sha256": cfg.process_allow_sha256,
        }

    def process_env(self) -> dict[str, str]:
        self.require("host:processes")
        return {str(key): str(value) for key, value in os.environ.items()}

    def process_db(self):
        self.require("host:processes")
        return self._conn

    def connection_allow(self) -> dict:
        self.require("host:connections")
        cfg = load_config(self._home / "config.json")
        return {
            "paths": cfg.connection_allow_paths,
            "remote": cfg.connection_allow_remote,
            "ports": cfg.connection_allow_ports,
        }

    def connection_block(self) -> tuple[str, ...]:
        self.require("host:connections")
        return load_config(self._home / "config.json").connection_block_remote

    def connection_db(self):
        self.require("host:connections")
        return self._conn

    def integrity_db(self):
        self.require("host:integrity")
        return self._conn

    def integrity_every(self) -> int:
        self.require("host:integrity")
        return load_config(self._home / "config.json").integrity_every_cycles

    def remember_decoy(self, decoy_id: int, fingerprint: str) -> None:
        self.require("host:decoys")
        from wraith.decoys import mark_decoy_seen

        mark_decoy_seen(self._conn, int(decoy_id), fingerprint)


class WraithCore:
    def __init__(
        self,
        home: Path,
        config: Config,
        conn,
        *,
        fresh: bool,
    ) -> None:
        self.home = home
        self.config = config
        self.conn = conn
        self.fresh = fresh
        self._secrets = None
        self._closed = False
        load_builtin()

    @property
    def secrets(self):
        if self._secrets is None:
            from wraith.secrets import open_store

            self._secrets = open_store(self.home, self.config.secrets_backend)
        return self._secrets

    @secrets.setter
    def secrets(self, value) -> None:
        self._secrets = value

    def __enter__(self) -> WraithCore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @classmethod
    def initialize(cls, home: Path, owner: str = "OPERATOR") -> WraithCore:
        home = _prepare_home(home)
        path = home / "config.json"
        existed = path.is_file()
        if existed:
            config = load_config(path)
        else:
            config = Config.defaults(owner)
            save_config(path, config)
        _tighten_dir(home)
        _tighten_dir(home / "logs")
        _tighten_dir(home / "secrets")
        _tighten_file(path)
        _tighten_file(home / "secrets" / "README.txt")
        conn = connect(database_path(home))
        try:
            migrate(conn)
            _tighten_file(database_path(home))
            setup_logging(home, config)
            core = cls(home, config, conn, fresh=not existed)
            if event_count(conn) == 0:
                append_event(
                    conn,
                    actor="owner",
                    action="core.init",
                    target=str(home),
                    detail=__version__,
                )
                get_logger().info("data directory initialized")
            return core
        except Exception:
            conn.close()
            close_logging()
            raise

    @classmethod
    def open(cls, home: Path) -> WraithCore:
        home = home.expanduser().resolve()
        path = home / "config.json"
        if not path.is_file():
            raise WraithError("not initialized. Run: wraith init")
        config = load_config(path)
        conn = connect(database_path(home))
        try:
            migrate(conn)
            setup_logging(home, config)
            return cls(home, config, conn, fresh=False)
        except Exception:
            conn.close()
            close_logging()
            raise

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.conn.close()
        finally:
            close_logging()

    def shutdown(self) -> None:
        self._require_open()
        append_event(
            self.conn,
            actor="owner",
            action="core.shutdown",
            detail=__version__,
        )
        get_logger().info("shutdown recorded")
        self.close()

    def status(self) -> dict:
        self._require_open()
        valid, detail, head = verify_chain(self.conn)
        warnings = [
            item
            for item in (
                _others_warning(self.home, "data directory"),
                _others_warning(self.home / "config.json", "config"),
                _others_warning(database_path(self.home), "database"),
                _others_warning(log_path(self.home), "log"),
            )
            if item is not None
        ]
        try:
            import shutil

            free: int | str = shutil.disk_usage(self.home).free
        except OSError:
            free = "unavailable"
        from wraith.checks import CHECKS
        from wraith.monitor.health import monitor_health

        health = monitor_health(
            self.conn,
            interval_seconds=self.config.monitor_interval,
            check_names=CHECKS(),
        )
        if health["message"]:
            warnings.append(health["message"])
        return {
            "product": "wraith",
            "version": __version__,
            "home": str(self.home),
            "owner": self.config.owner,
            "schema_version": current_version(self.conn),
            "assets": count_rows(self.conn, "assets"),
            "findings": count_rows(self.conn, "findings"),
            "investigations": count_rows(self.conn, "investigations"),
            "audit_events": count_rows(self.conn, "events"),
            "audit_valid": valid,
            "audit_detail": detail,
            "audit_head": head,
            "modules": [module.name for module in registered_modules()],
            "secrets_backend": self.config.secrets_backend,
            "backup_encryption": self.config.backup_encryption,
            "plaintext_backups": self.config.backup_encryption == "none",
            "daemon": False,
            "monitor_running": monitor_is_running(self.home),
            "monitor_stale": bool(health["stale"]),
            "log_file": str(log_path(self.home)),
            "home_bytes": _directory_bytes(self.home),
            "volume_free_bytes": free,
            "warnings": warnings,
        }

    def grant(self, module_name: str, permission: str) -> None:
        self._require_open()
        updated = self.config.with_grant(module_name, permission)
        save_config(self.home / "config.json", updated)
        self.config = updated
        append_event(
            self.conn,
            actor="owner",
            action="module.grant",
            target=module_name,
            detail=permission,
        )
        get_logger().info("permission granted module=%s permission=%s", module_name, permission)

    def revoke(self, module_name: str, permission: str) -> None:
        self._require_open()
        updated = self.config.with_revoke(module_name, permission)
        save_config(self.home / "config.json", updated)
        self.config = updated
        append_event(
            self.conn,
            actor="owner",
            action="module.revoke",
            target=module_name,
            detail=permission,
        )
        get_logger().info("permission revoked module=%s permission=%s", module_name, permission)

    def run_module(self, name: str) -> ModuleResult:
        self._require_open()
        module = get_module(name)
        granted = self.config.granted(name)
        missing = missing_permissions(module.required_permissions, granted)
        run_id = start_module_run(self.conn, name)
        if missing:
            detail = "missing " + ", ".join(missing)
            self._finish_run(
                run_id,
                status="denied",
                action="module.denied",
                detail=detail,
                actor="owner",
                target=name,
            )
            joined = ", ".join(missing)
            raise WraithError(
                f"module {name} is missing permission(s): {joined}. "
                f"Grant with: wraith module grant {name} <permission>"
            )
        try:
            result = module.run(
                RunContext(granted=granted, _home=self.home, _conn=self.conn)
            )
        except WraithError as exc:
            self._finish_run(
                run_id,
                status="error",
                action="module.error",
                detail=redact(str(exc))[:500],
                actor=name,
                target=name,
            )
            raise
        except Exception as exc:
            self._finish_run(
                run_id,
                status="error",
                action="module.error",
                detail=type(exc).__name__,
                actor=name,
                target=name,
            )
            raise WraithError(f"module {name} failed") from exc
        status = "ok" if result.ok else "error"
        self._finish_run(
            run_id,
            status=status,
            action="module.run",
            detail=redact(result.summary)[:500],
            actor=name,
            target=name,
        )
        return result

    def init_vault(self, passphrase: str) -> None:
        from wraith.backup import ALGORITHM
        from wraith.secrets import VAULT_FILENAME, FileSecretStore

        self._require_open()
        check_new_passphrase(passphrase)
        if self.config.secrets_backend == "file" or (self.home / "secrets" / VAULT_FILENAME).exists():
            raise WraithError("secrets vault already exists. Nothing was changed.")
        store = FileSecretStore(self.home / "secrets" / VAULT_FILENAME)
        store.create(passphrase)
        updated = replace(
            self.config,
            secrets_backend="file",
            backup_encryption=ALGORITHM,
        )
        try:
            save_config(self.home / "config.json", updated)
        except Exception:
            store.path.unlink(missing_ok=True)
            raise
        self.config = updated
        self.secrets = store
        self._audit("secret.init", detail='{"backend":"file"}')
        get_logger().info("secrets vault created")

    def unlock_vault(self, passphrase: str) -> None:
        """Check the passphrase against the vault. It is not stored."""
        self._require_open()
        store = self._vault()
        try:
            store.unlock(passphrase)
        except WraithError:
            self._audit("secret.unlock", detail='{"result":"rejected"}')
            get_logger().info("vault unlock rejected")
            raise
        self._audit("secret.unlock", detail='{"result":"ok"}')
        get_logger().info("vault unlocked")

    def put_secret(self, name: str, value: str, passphrase: str) -> None:
        self._require_open()
        store = self._vault()
        try:
            store.put(name, value, passphrase)
        except WraithError:
            self._audit("secret.set", target=name, detail='{"result":"rejected"}')
            get_logger().info("secret store rejected")
            raise
        self._audit("secret.set", target=name, detail='{"result":"ok"}')
        get_logger().info("secret stored")

    def get_secret(self, name: str, passphrase: str) -> str:
        self._require_open()
        store = self._vault()
        try:
            value = store.get(name, passphrase)
        except WraithError:
            self._audit("secret.get", target=name, detail='{"result":"rejected"}')
            get_logger().info("secret read rejected")
            raise
        self._audit("secret.get", target=name, detail='{"result":"ok"}')
        get_logger().info("secret read")
        return value

    def delete_secret(self, name: str, passphrase: str) -> None:
        self._require_open()
        store = self._vault()
        try:
            store.delete(name, passphrase)
        except WraithError:
            self._audit("secret.delete", target=name, detail='{"result":"rejected"}')
            get_logger().info("secret delete rejected")
            raise
        self._audit("secret.delete", target=name, detail='{"result":"ok"}')
        get_logger().info("secret deleted")

    def export(self, destination: Path, *, encrypt: bool, passphrase: str | None = None) -> dict:
        from wraith.backup import export_backup

        self._require_open()
        try:
            report = export_backup(
                home=self.home,
                conn=self.conn,
                destination=destination,
                algorithm=self.config.backup_encryption,
                encrypt_requested=encrypt,
                passphrase=passphrase,
            )
        except WraithError:
            self._audit(
                "backup.export",
                detail=json.dumps(
                    {"result": "rejected", "algorithm": self.config.backup_encryption},
                    sort_keys=True,
                ),
            )
            get_logger().info("backup export rejected")
            raise
        self._audit(
            "backup.export",
            target=Path(str(report["archive"])).name,
            detail=json.dumps(
                {
                    "result": "ok",
                    "algorithm": report["encryption"],
                    "plaintext": bool(report["plaintext"]),
                    "sha256": report["sha256"],
                },
                sort_keys=True,
            ),
        )
        get_logger().info("backup exported")
        return report

    def verify_encrypted_backup(self, archive: Path, passphrase: str) -> dict:
        from wraith.backup import verify_backup

        self._require_open()
        try:
            report = verify_backup(archive=archive, passphrase=passphrase)
        except WraithError:
            self._audit("backup.verify", detail='{"result":"rejected"}')
            get_logger().info("backup verify rejected")
            raise
        self._audit(
            "backup.verify",
            target=Path(str(report["archive"])).name,
            detail=json.dumps({"result": "ok", "sha256": report["sha256"]}, sort_keys=True),
        )
        get_logger().info("backup verified")
        return report

    def restore_encrypted_backup(self, archive: Path, destination: Path, passphrase: str) -> dict:
        from wraith.backup import restore_backup

        self._require_open()
        try:
            report = restore_backup(
                archive=archive, destination=destination, passphrase=passphrase
            )
        except WraithError:
            self._audit("backup.restore", detail='{"result":"rejected"}')
            get_logger().info("backup restore rejected")
            raise
        self._audit(
            "backup.restore",
            target=Path(str(report["archive"])).name,
            detail=json.dumps({"result": "ok", "sha256": report["sha256"]}, sort_keys=True),
        )
        get_logger().info("backup restored")
        return report

    def _vault(self) -> FileSecretStore:
        from wraith.secrets import FileSecretStore

        if not isinstance(self.secrets, FileSecretStore):
            raise WraithError(
                "no secret backend is configured. Run: wraith secret init. "
                "Nothing was read, stored, or deleted."
            )
        return self.secrets

    def _audit(self, action: str, *, target: str = "", detail: str = "") -> None:
        append_event(
            self.conn,
            actor="owner",
            action=action,
            target=target,
            detail=detail,
        )

    def _finish_run(
        self,
        run_id: int,
        *,
        status: str,
        action: str,
        detail: str,
        actor: str,
        target: str,
    ) -> None:
        with immediate(self.conn):
            finish_module_run(
                self.conn,
                run_id,
                status=status,
                detail=detail,
                in_transaction=True,
            )
            append_event(
                self.conn,
                actor=actor,
                action=action,
                target=target,
                detail=detail,
                in_transaction=True,
            )

    def _require_open(self) -> None:
        if self._closed:
            raise WraithError("this session is already closed")


def _prepare_home(home: Path) -> Path:
    home = home.expanduser().resolve()
    if home.exists() and not home.is_dir():
        raise WraithError("home path is a file, not a directory")
    home.mkdir(parents=True, exist_ok=True)
    (home / "logs").mkdir(exist_ok=True)
    from wraith.vaulttext import README_TEXT

    secrets = home / "secrets"
    secrets.mkdir(exist_ok=True)
    readme = secrets / "README.txt"
    if not readme.exists():
        readme.write_text(README_TEXT, encoding="utf-8")
    return home
