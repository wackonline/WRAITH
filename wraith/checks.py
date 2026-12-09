"""Monitor check names, in registration order."""

from __future__ import annotations


def CHECKS() -> tuple[str, ...]:
    """Checks the monitor runs. Built from the module registry."""
    from wraith.core.registry import monitor_check_names
    from wraith.modules import builtins_loaded, load_builtin

    if not builtins_loaded():
        load_builtin()
    return monitor_check_names()
