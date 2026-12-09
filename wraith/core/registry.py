"""In-process registry. Phase 1 loads built-ins only. It does not import from disk."""

from __future__ import annotations

from wraith.core.permissions import check_module_name, check_permission
from wraith.errors import WraithError
from wraith.modules.base import WraithModule

_MODULES: dict[str, WraithModule] = {}


def register(module: WraithModule) -> None:
    check_module_name(module.name)
    for permission in module.required_permissions:
        check_permission(permission)
    existing = _MODULES.get(module.name)
    if existing is None:
        _MODULES[module.name] = module
        return
    if existing == module:
        return
    raise WraithError(f"module {module.name} is already registered")


def get_module(name: str) -> WraithModule:
    check_module_name(name)
    module = _MODULES.get(name)
    if module is None:
        known = ", ".join(sorted(_MODULES)) or "(none)"
        raise WraithError(f"unknown module {name!r}. Known: {known}")
    return module


def registered_modules() -> list[WraithModule]:
    return [_MODULES[name] for name in sorted(_MODULES)]


def monitor_check_names() -> tuple[str, ...]:
    """Monitor checks in the order they were registered."""
    return tuple(
        name for name, module in _MODULES.items() if module.is_monitor_check
    )
