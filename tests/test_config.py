import json

import pytest

from wraith.config import Config, load_config, save_config
from wraith.errors import WraithError


def test_defaults_round_trip(tmp_path):
    cfg = Config.defaults("OPERATOR")
    path = tmp_path / "config.json"
    save_config(path, cfg)
    loaded = load_config(path)
    assert loaded.owner == "OPERATOR"
    assert loaded.version == 1
    assert loaded.log_max_bytes == 1_048_576
    assert loaded.log_backup_count == 3
    assert loaded.log_level == "INFO"
    assert loaded.secrets_backend == "unavailable"
    assert loaded.backup_encryption == "none"
    assert loaded.permissions == {}
    assert loaded.monitor_interval == 3600
    assert loaded.monitor_paths == ()
    assert loaded.action_auto_holdfile is False
    assert loaded.action_rate_limit_seconds == 300
    assert loaded.to_dict() == json.loads(path.read_text(encoding="utf-8"))


def test_missing_keys_use_defaults():
    cfg = Config.from_dict({"version": 1, "owner": "OPERATOR"})
    assert cfg.log_level == "INFO"
    assert cfg.secrets_backend == "unavailable"
    assert cfg.monitor_interval == 3600
    assert cfg.monitor_paths == ()
    assert cfg.action_auto_holdfile is False
    assert cfg.action_rate_limit_seconds == 300


def test_rejects_unknown_key():
    with pytest.raises(WraithError, match="unknown key"):
        Config.from_dict({"version": 1, "owner": "OPERATOR", "extra": 1})


def test_rejects_secret_key():
    with pytest.raises(WraithError, match="Secrets do not go in config"):
        Config.from_dict({"version": 1, "owner": "OPERATOR", "password": "hunter2"})


def test_rejects_secret_shaped_value():
    with pytest.raises(WraithError, match="looks like a secret"):
        Config.from_dict({"version": 1, "owner": "token=abcdefghij"})


def test_rejects_bool_version_and_bad_ranges():
    with pytest.raises(WraithError, match="integer"):
        Config.from_dict({"version": True, "owner": "OPERATOR"})
    with pytest.raises(WraithError, match="max_bytes"):
        Config.from_dict({"version": 1, "owner": "OPERATOR", "logging": {"max_bytes": 10}})
    with pytest.raises(WraithError, match="unavailable"):
        Config.from_dict({"version": 1, "owner": "OPERATOR", "secrets": {"backend": "keyring"}})
    with pytest.raises(WraithError, match="none"):
        Config.from_dict(
            {"version": 1, "owner": "OPERATOR", "backup": {"encryption": "age"}}
        )
    with pytest.raises(WraithError, match="interval_seconds"):
        Config.from_dict({"version": 1, "owner": "OPERATOR", "monitor": {"interval_seconds": True}})
    with pytest.raises(WraithError, match="between 60 and 86400"):
        Config.from_dict({"version": 1, "owner": "OPERATOR", "monitor": {"interval_seconds": 1}})
    with pytest.raises(WraithError, match="unknown key"):
        Config.from_dict(
            {"version": 1, "owner": "OPERATOR", "monitor": {"interval_seconds": 60, "extra": 1}}
        )


def test_grant_and_revoke_round_trip():
    cfg = Config.defaults().with_grant("self_check", "self:read")
    assert cfg.granted("self_check") == frozenset({"self:read"})
    cfg = cfg.with_grant("self_check", "self:read")
    assert cfg.permissions["self_check"] == ("self:read",)
    cfg = cfg.with_revoke("self_check", "self:read")
    assert "self_check" not in cfg.permissions
    with pytest.raises(WraithError, match="unknown permission"):
        Config.defaults().with_grant("self_check", "network:scan")
    with pytest.raises(WraithError, match="not granted"):
        Config.defaults().with_revoke("self_check", "self:read")
