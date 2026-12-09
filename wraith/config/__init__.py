"""Local JSON configuration. Unknown keys are refused. Missing keys use defaults.

JSON is the on-disk format because the Python 3.11+ standard library can read
and write it. A hand-rolled TOML writer would be one more parser to trust.
The schema is small and checked on every load.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace
from pathlib import Path

from wraith.core.permissions import check_module_name, check_permission
from wraith.errors import WraithError
from wraith.redact import FORBIDDEN_CONFIG_KEYS, looks_like_secret

_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR"})
_SECRET_BACKENDS = frozenset({"unavailable", "file"})
_BACKUP_ENCRYPTION = frozenset({"none", "aes-256-gcm"})
_TOP_KEYS = frozenset(
    {
        "version",
        "owner",
        "logging",
        "secrets",
        "backup",
        "permissions",
        "monitor",
        "actions",
        "defense",
        "processes",
        "connections",
        "integrity",
        "selfcheck",
    }
)
_LOG_KEYS = frozenset({"max_bytes", "backup_count", "level"})
_SECRETS_KEYS = frozenset({"backend"})
_BACKUP_KEYS = frozenset({"encryption"})
_MONITOR_KEYS = frozenset({"interval_seconds", "paths"})
_ACTIONS_KEYS = frozenset({"auto"})
_AUTO_KEYS = frozenset(
    {"holdfile", "firewallrule", "closeprogram", "offline", "rate_limit_seconds"}
)
_DEFENSE_KEYS = frozenset({"rules"})
_PROCESS_KEYS = frozenset({"allow"})
_ALLOW_KEYS = frozenset({"paths", "prefixes", "sha256"})
_CONNECTION_KEYS = frozenset({"allow", "block"})
_CONNECTION_ALLOW_KEYS = frozenset({"paths", "remote", "ports"})
_CONNECTION_BLOCK_KEYS = frozenset({"remote"})
_INTEGRITY_KEYS = frozenset({"every_cycles"})
_SELFCHECK_KEYS = frozenset({"hosts"})
_SELFCHECK_HOST_KEYS = frozenset({"ip", "label"})

MIN_LOG_BYTES = 64 * 1024
MAX_LOG_BYTES = 8 * 1024 * 1024
MIN_INTERVAL_SECONDS = 60
MAX_INTERVAL_SECONDS = 24 * 60 * 60
DEFAULT_INTERVAL_SECONDS = 60 * 60
DEFAULT_INTEGRITY_SECONDS = 60 * 60
DEFAULT_ACTION_RATE_SECONDS = 300
MAX_MONITOR_PATHS = 32
MAX_MONITOR_PATH_LENGTH = 1024


def _reject_bool_int(value: object, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WraithError(f"{path} must be an integer")
    return value


def _as_str(value: object, path: str) -> str:
    if not isinstance(value, str):
        raise WraithError(f"{path} must be a string")
    if looks_like_secret(value):
        raise WraithError(f"{path} looks like a secret and was refused")
    return value


def _walk_forbidden(value: object, path: str) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise WraithError(f"{path} has a non-string key")
            if key.lower() in FORBIDDEN_CONFIG_KEYS:
                raise WraithError(
                    f"{path}.{key} is not allowed. Secrets do not go in config."
                )
            _walk_forbidden(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _walk_forbidden(item, f"{path}[{index}]")
    elif isinstance(value, str):
        if looks_like_secret(value):
            raise WraithError(f"{path} looks like a secret and was refused")


def _unknown(data: dict, allowed: frozenset[str], path: str) -> None:
    extra = sorted(set(data) - allowed)
    if extra:
        raise WraithError(
            f"{path} has unknown key(s): {', '.join(extra)}. "
            "Remove them. This build will not ignore unrecognised config."
        )


@dataclass
class Config:
    version: int = 1
    owner: str = "OPERATOR"
    log_max_bytes: int = 1_048_576
    log_backup_count: int = 3
    log_level: str = "INFO"
    secrets_backend: str = "unavailable"
    backup_encryption: str = "none"
    permissions: dict[str, tuple[str, ...]] = field(default_factory=dict)
    monitor_interval: int = DEFAULT_INTERVAL_SECONDS
    monitor_paths: tuple[str, ...] = ()
    action_auto_holdfile: bool = False
    action_auto_firewallrule: bool = False
    action_auto_closeprogram: bool = False
    action_auto_offline: bool = False
    action_rate_limit_seconds: int = DEFAULT_ACTION_RATE_SECONDS
    defense_rules: tuple = ()
    process_allow_paths: tuple[str, ...] = ()
    process_allow_prefixes: tuple[str, ...] = ()
    process_allow_sha256: tuple[str, ...] = ()
    connection_allow_paths: tuple[str, ...] = ()
    connection_allow_remote: tuple[str, ...] = ()
    connection_allow_ports: tuple[int, ...] = ()
    connection_block_remote: tuple[str, ...] = ()
    integrity_every_cycles: int = 1
    selfcheck_hosts: tuple[tuple[str, str], ...] = ()

    @classmethod
    def defaults(cls, owner: str = "OPERATOR") -> Config:
        return cls.from_dict({"version": 1, "owner": owner})

    @classmethod
    def from_dict(cls, data: object) -> Config:
        if not isinstance(data, dict):
            raise WraithError("config must be a JSON object")
        _walk_forbidden(data, "config")
        _unknown(data, _TOP_KEYS, "config")
        version = _reject_bool_int(data.get("version", 1), "config.version")
        if version != 1:
            raise WraithError(
                f"config.version {version} is not supported by this build (expected 1)"
            )
        owner = _as_str(data.get("owner", "OPERATOR"), "config.owner").strip()
        if not owner or len(owner) > 64 or any(ord(ch) < 32 for ch in owner):
            raise WraithError("config.owner must be 1..64 characters without control characters")

        logging_raw = data.get("logging", {})
        if not isinstance(logging_raw, dict):
            raise WraithError("config.logging must be an object")
        _unknown(logging_raw, _LOG_KEYS, "config.logging")
        max_bytes = _reject_bool_int(
            logging_raw.get("max_bytes", 1_048_576), "config.logging.max_bytes"
        )
        if not MIN_LOG_BYTES <= max_bytes <= MAX_LOG_BYTES:
            raise WraithError(
                "config.logging.max_bytes must be between 65536 and 8388608"
            )
        backup_count = _reject_bool_int(
            logging_raw.get("backup_count", 3), "config.logging.backup_count"
        )
        if not 1 <= backup_count <= 5:
            raise WraithError("config.logging.backup_count must be between 1 and 5")
        level = _as_str(logging_raw.get("level", "INFO"), "config.logging.level").upper()
        if level not in _LOG_LEVELS:
            raise WraithError("config.logging.level must be DEBUG, INFO, WARNING, or ERROR")

        secrets_raw = data.get("secrets", {})
        if not isinstance(secrets_raw, dict):
            raise WraithError("config.secrets must be an object")
        _unknown(secrets_raw, _SECRETS_KEYS, "config.secrets")
        backend = _as_str(
            secrets_raw.get("backend", "unavailable"), "config.secrets.backend"
        )
        if backend not in _SECRET_BACKENDS:
            raise WraithError(
                "config.secrets.backend must be 'unavailable' or 'file'. "
                "This build does not use an OS keyring."
            )

        backup_raw = data.get("backup", {})
        if not isinstance(backup_raw, dict):
            raise WraithError("config.backup must be an object")
        _unknown(backup_raw, _BACKUP_KEYS, "config.backup")
        encryption = _as_str(
            backup_raw.get("encryption", "none"), "config.backup.encryption"
        )
        if encryption not in _BACKUP_ENCRYPTION:
            raise WraithError(
                "config.backup.encryption must be 'none' or 'aes-256-gcm'."
            )

        permissions_raw = data.get("permissions", {})
        if not isinstance(permissions_raw, dict):
            raise WraithError("config.permissions must be an object")
        permissions: dict[str, tuple[str, ...]] = {}
        for name, granted in permissions_raw.items():
            module_name = check_module_name(str(name))
            if not isinstance(granted, list) or not all(
                isinstance(item, str) for item in granted
            ):
                raise WraithError(
                    f"config.permissions.{module_name} must be a list of strings"
                )
            cleaned = tuple(sorted({check_permission(item) for item in granted}))
            permissions[module_name] = cleaned

        monitor_raw = data.get("monitor", {})
        if not isinstance(monitor_raw, dict):
            raise WraithError("config.monitor must be an object")
        _unknown(monitor_raw, _MONITOR_KEYS, "config.monitor")
        interval = _reject_bool_int(
            monitor_raw.get("interval_seconds", DEFAULT_INTERVAL_SECONDS),
            "config.monitor.interval_seconds",
        )
        if not MIN_INTERVAL_SECONDS <= interval <= MAX_INTERVAL_SECONDS:
            raise WraithError(
                "config.monitor.interval_seconds must be between 60 and 86400"
            )
        paths = _monitor_paths(monitor_raw.get("paths", []))

        actions_raw = data.get("actions", {})
        if not isinstance(actions_raw, dict):
            raise WraithError("config.actions must be an object")
        _unknown(actions_raw, _ACTIONS_KEYS, "config.actions")
        auto_raw = actions_raw.get("auto", {})
        if not isinstance(auto_raw, dict):
            raise WraithError("config.actions.auto must be an object")
        _unknown(auto_raw, _AUTO_KEYS, "config.actions.auto")
        auto_flags = {}
        for name in ("holdfile", "firewallrule", "closeprogram", "offline"):
            flag = auto_raw.get(name, False)
            if not isinstance(flag, bool):
                raise WraithError(f"config.actions.auto.{name} must be true or false")
            auto_flags[name] = flag
        action_rate = _reject_bool_int(
            auto_raw.get("rate_limit_seconds", DEFAULT_ACTION_RATE_SECONDS),
            "config.actions.auto.rate_limit_seconds",
        )
        if not MIN_INTERVAL_SECONDS <= action_rate <= MAX_INTERVAL_SECONDS:
            raise WraithError(
                "config.actions.auto.rate_limit_seconds must be between 60 and 86400"
            )

        from wraith.actions.policy import default_rules, validate_policy

        if "defense" not in data:
            defense_rules = default_rules()
        else:
            defense_raw = data.get("defense")
            if not isinstance(defense_raw, dict):
                raise WraithError("config.defense must be an object")
            _unknown(defense_raw, _DEFENSE_KEYS, "config.defense")
            defense_rules = validate_policy(defense_raw.get("rules", []))

        if "processes" not in data:
            allow_paths: tuple[str, ...] = ()
            allow_prefixes: tuple[str, ...] = ()
            allow_sha: tuple[str, ...] = ()
        else:
            process_raw = data.get("processes")
            if not isinstance(process_raw, dict):
                raise WraithError("config.processes must be an object")
            _unknown(process_raw, _PROCESS_KEYS, "config.processes")
            allow_raw = process_raw.get("allow", {})
            if not isinstance(allow_raw, dict):
                raise WraithError("config.processes.allow must be an object")
            _unknown(allow_raw, _ALLOW_KEYS, "config.processes.allow")
            allow_paths = _string_list(allow_raw.get("paths", []), "config.processes.allow.paths")
            allow_prefixes = _string_list(
                allow_raw.get("prefixes", []), "config.processes.allow.prefixes"
            )
            allow_sha = _sha256_list(allow_raw.get("sha256", []))

        if "connections" not in data:
            connection_paths: tuple[str, ...] = ()
            connection_remote: tuple[str, ...] = ()
            connection_ports: tuple[int, ...] = ()
            connection_block: tuple[str, ...] = ()
        else:
            connection_raw = data.get("connections")
            if not isinstance(connection_raw, dict):
                raise WraithError("config.connections must be an object")
            _unknown(connection_raw, _CONNECTION_KEYS, "config.connections")
            connection_allow = connection_raw.get("allow", {})
            connection_block_raw = connection_raw.get("block", {})
            if not isinstance(connection_allow, dict):
                raise WraithError("config.connections.allow must be an object")
            if not isinstance(connection_block_raw, dict):
                raise WraithError("config.connections.block must be an object")
            _unknown(connection_allow, _CONNECTION_ALLOW_KEYS, "config.connections.allow")
            _unknown(connection_block_raw, _CONNECTION_BLOCK_KEYS, "config.connections.block")
            connection_paths = _string_list(
                connection_allow.get("paths", []), "config.connections.allow.paths"
            )
            connection_remote = _network_list(
                connection_allow.get("remote", []), "config.connections.allow.remote"
            )
            connection_ports = _port_list(connection_allow.get("ports", []))
            connection_block = _network_list(
                connection_block_raw.get("remote", []), "config.connections.block.remote"
            )

        integrity_raw = data.get("integrity", {})
        if not isinstance(integrity_raw, dict):
            raise WraithError("config.integrity must be an object")
        _unknown(integrity_raw, _INTEGRITY_KEYS, "config.integrity")
        if "every_cycles" in integrity_raw:
            every_cycles = _reject_bool_int(
                integrity_raw["every_cycles"], "config.integrity.every_cycles"
            )
        else:
            every_cycles = max(1, DEFAULT_INTEGRITY_SECONDS // interval)
        if not 1 <= every_cycles <= 10000:
            raise WraithError("config.integrity.every_cycles must be between 1 and 10000")

        selfcheck_raw = data.get("selfcheck", {})
        if not isinstance(selfcheck_raw, dict):
            raise WraithError("config.selfcheck must be an object")
        _unknown(selfcheck_raw, _SELFCHECK_KEYS, "config.selfcheck")
        hosts = _selfcheck_hosts(selfcheck_raw.get("hosts", []))

        return cls(
            version=version,
            owner=owner,
            log_max_bytes=max_bytes,
            log_backup_count=backup_count,
            log_level=level,
            secrets_backend=backend,
            backup_encryption=encryption,
            permissions=permissions,
            monitor_interval=interval,
            monitor_paths=paths,
            action_auto_holdfile=auto_flags["holdfile"],
            action_auto_firewallrule=auto_flags["firewallrule"],
            action_auto_closeprogram=auto_flags["closeprogram"],
            action_auto_offline=auto_flags["offline"],
            action_rate_limit_seconds=action_rate,
            defense_rules=defense_rules,
            process_allow_paths=allow_paths,
            process_allow_prefixes=allow_prefixes,
            process_allow_sha256=allow_sha,
            connection_allow_paths=connection_paths,
            connection_allow_remote=connection_remote,
            connection_allow_ports=connection_ports,
            connection_block_remote=connection_block,
            integrity_every_cycles=every_cycles,
            selfcheck_hosts=hosts,
        )

    def granted(self, module_name: str) -> frozenset[str]:
        return frozenset(self.permissions.get(module_name, ()))

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "owner": self.owner,
            "logging": {
                "max_bytes": self.log_max_bytes,
                "backup_count": self.log_backup_count,
                "level": self.log_level,
            },
            "secrets": {"backend": self.secrets_backend},
            "backup": {"encryption": self.backup_encryption},
            "permissions": {
                name: list(self.permissions[name]) for name in sorted(self.permissions)
            },
            "monitor": {
                "interval_seconds": self.monitor_interval,
                "paths": list(self.monitor_paths),
            },
            "actions": {
                "auto": {
                    "holdfile": self.action_auto_holdfile,
                    "firewallrule": self.action_auto_firewallrule,
                    "closeprogram": self.action_auto_closeprogram,
                    "offline": self.action_auto_offline,
                    "rate_limit_seconds": self.action_rate_limit_seconds,
                }
            },
            "defense": {"rules": [dict(rule) for rule in self.defense_rules]},
            "processes": {
                "allow": {
                    "paths": list(self.process_allow_paths),
                    "prefixes": list(self.process_allow_prefixes),
                    "sha256": list(self.process_allow_sha256),
                }
            },
            "connections": {
                "allow": {
                    "paths": list(self.connection_allow_paths),
                    "remote": list(self.connection_allow_remote),
                    "ports": list(self.connection_allow_ports),
                },
                "block": {"remote": list(self.connection_block_remote)},
            },
            "integrity": {"every_cycles": self.integrity_every_cycles},
            "selfcheck": {
                "hosts": [
                    {"ip": ip, "label": label} for ip, label in self.selfcheck_hosts
                ]
            },
        }

    def with_grant(self, module_name: str, permission: str) -> Config:
        module_name = check_module_name(module_name)
        permission = check_permission(permission)
        current = list(self.permissions.get(module_name, ()))
        if permission not in current:
            current.append(permission)
        updated = dict(self.permissions)
        updated[module_name] = tuple(sorted(set(current)))
        return replace(self, permissions=updated)

    def with_revoke(self, module_name: str, permission: str) -> Config:
        module_name = check_module_name(module_name)
        permission = check_permission(permission)
        current = list(self.permissions.get(module_name, ()))
        if permission not in current:
            raise WraithError(
                f"{permission} is not granted to {module_name}"
            )
        remaining = tuple(item for item in current if item != permission)
        updated = dict(self.permissions)
        if remaining:
            updated[module_name] = remaining
        else:
            updated.pop(module_name, None)
        return replace(self, permissions=updated)

    def with_action_auto(
        self,
        *,
        holdfile: bool | None = None,
        firewallrule: bool | None = None,
        closeprogram: bool | None = None,
        offline: bool | None = None,
    ) -> Config:
        updates = {
            "action_auto_holdfile": holdfile,
            "action_auto_firewallrule": firewallrule,
            "action_auto_closeprogram": closeprogram,
            "action_auto_offline": offline,
        }
        chosen = {key: value for key, value in updates.items() if value is not None}
        if not chosen:
            raise WraithError("config.actions.auto needs a true or false value")
        for key, value in chosen.items():
            if not isinstance(value, bool):
                raise WraithError(f"{key} must be true or false")
        return replace(self, **chosen)


def _string_list(value: object, path: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise WraithError(f"{path} must be a list of strings")
    if len(value) > 64:
        raise WraithError(f"{path} has more than 64 entries")
    cleaned = []
    for index, item in enumerate(value):
        text = _as_str(item, f"{path}[{index}]").strip()
        if not text or any(ord(ch) < 32 for ch in text):
            raise WraithError(f"{path}[{index}] must be a single line")
        cleaned.append(text)
    return tuple(cleaned)


def _network_list(value: object, path: str) -> tuple[str, ...]:
    import ipaddress

    items = _string_list(value, path)
    for index, item in enumerate(items):
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise WraithError(f"{path}[{index}] must be an IP address or CIDR") from exc
    return items


def _port_list(value: object) -> tuple[int, ...]:
    if not isinstance(value, list):
        raise WraithError("config.connections.allow.ports must be a list")
    ports = []
    for index, item in enumerate(value):
        number = _reject_bool_int(item, f"config.connections.allow.ports[{index}]")
        if not 1 <= number <= 65535:
            raise WraithError(
                f"config.connections.allow.ports[{index}] must be from 1 to 65535"
            )
        ports.append(number)
    return tuple(ports)


def _sha256_list(value: object) -> tuple[str, ...]:
    items = _string_list(value, "config.processes.allow.sha256")
    for index, item in enumerate(items):
        if len(item) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in item):
            raise WraithError(
                f"config.processes.allow.sha256[{index}] must be 64 hex characters"
            )
    return tuple(item.lower() for item in items)


def _monitor_paths(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise WraithError("config.monitor.paths must be a list of strings")
    if len(value) > MAX_MONITOR_PATHS:
        raise WraithError(
            f"config.monitor.paths has more than {MAX_MONITOR_PATHS} entries"
        )
    cleaned: list[str] = []
    for index, item in enumerate(value):
        path = f"config.monitor.paths[{index}]"
        if not isinstance(item, str):
            raise WraithError(f"{path} must be a string")
        text = item.strip()
        if not text:
            raise WraithError(f"{path} is empty")
        if len(text) > MAX_MONITOR_PATH_LENGTH:
            raise WraithError(
                f"{path} is longer than {MAX_MONITOR_PATH_LENGTH} characters"
            )
        if any(ord(ch) < 32 for ch in text):
            raise WraithError(f"{path} must be single-line text")
        if looks_like_secret(text):
            raise WraithError(f"{path} looks like a secret and was refused")
        cleaned.append(text)
    return tuple(cleaned)


def _selfcheck_hosts(value: object) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list):
        raise WraithError("config.selfcheck.hosts must be a list")
    if len(value) > 32:
        raise WraithError("config.selfcheck.hosts has more than 32 entries")
    from wraith.selfcheck.hosts import clean_label, registrable

    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        path = f"config.selfcheck.hosts[{index}]"
        if not isinstance(item, dict):
            raise WraithError(f"{path} must be an object")
        _unknown(item, _SELFCHECK_HOST_KEYS, path)
        ip = registrable(str(item.get("ip") or ""))
        label = clean_label(str(item.get("label") or ""))
        if ip in seen:
            raise WraithError(f"{ip} is listed twice")
        seen.add(ip)
        found.append((ip, label))
    return tuple(found)


def config_path(home: Path) -> Path:
    return home / "config.json"


def load_config(path: Path) -> Config:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise WraithError(f"cannot read config: {exc.strerror}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise WraithError(f"config is not valid JSON ({exc.msg})") from exc
    return Config.from_dict(data)


def save_config(path: Path, cfg: Config) -> None:
    payload = json.dumps(cfg.to_dict(), indent=2) + "\n"
    # Refuse to persist a document this build would not load.
    Config.from_dict(json.loads(payload))
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(payload, encoding="utf-8")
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

