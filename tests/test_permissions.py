from wraith.cli import main
from wraith.core.permissions import missing_permissions
from wraith.errors import WraithError
from wraith.modules.base import ModuleResult, WraithModule
import pytest


def test_missing_permissions_is_default_deny():
    required = frozenset({"self:read", "assets:read"})
    assert missing_permissions(required, frozenset()) == ["assets:read", "self:read"]
    assert missing_permissions(required, frozenset({"self:read"})) == ["assets:read"]
    assert missing_permissions(required, required) == []


def test_module_must_declare_a_known_permission():
    def _run(_ctx):
        return ModuleResult(ok=True, summary="nope", data={})

    with pytest.raises(WraithError):
        WraithModule(
            name="empty_mod",
            description="declares nothing",
            required_permissions=frozenset(),
            run=_run,
        )
    with pytest.raises(WraithError, match="unknown permission"):
        WraithModule(
            name="bad_mod",
            description="asks for a permission that does not exist",
            required_permissions=frozenset({"network:scan"}),
            run=_run,
        )


def test_cli_denies_until_the_owner_grants(home, capsys):
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "module", "run", "self_check"]) == 1
    denied = capsys.readouterr().err
    assert "self:read" in denied
    assert main(["--home", str(home), "module", "grant", "self_check", "self:read"]) == 0
    assert main(["--home", str(home), "module", "run", "self_check"]) == 0
    ran = capsys.readouterr().out
    assert "self-check completed" in ran
    assert "data_dir_mode:" in ran
    assert main(["--home", str(home), "module", "revoke", "self_check", "self:read"]) == 0
    assert main(["--home", str(home), "module", "run", "self_check"]) == 1
    assert main(["--home", str(home), "module", "grant", "self_check", "network:scan"]) == 1
