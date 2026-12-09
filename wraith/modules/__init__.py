"""Built-in modules. Import of this package does not import the registry.

``wraith.core.registry`` imports ``wraith.modules.base``. Loading that
submodule executes this file first, so this file must not import the registry
at import time.
"""

_LOADED = False


def load_builtin() -> None:
    global _LOADED
    from wraith.core.registry import register
    from wraith.modules.actions_mod import ACTIONS
    from wraith.modules.antivirus_check import ANTIVIRUS
    from wraith.modules.decoys_check import DECOYS
    from wraith.modules.connections_check import CONNECTIONS
    from wraith.modules.integrity_check import INTEGRITY
    from wraith.modules.processes_check import PROCESSES
    from wraith.modules.files_check import FILES
    from wraith.modules.logins_check import LOGINS
    from wraith.modules.network_check import NETWORK
    from wraith.modules.self_check import SELF_CHECK
    from wraith.modules.startup_check import STARTUP

    register(SELF_CHECK)
    register(FILES)
    register(STARTUP)
    register(NETWORK)
    register(LOGINS)
    register(ANTIVIRUS)
    register(DECOYS)
    register(PROCESSES)
    register(CONNECTIONS)
    register(INTEGRITY)
    register(ACTIONS)
    _LOADED = True


def builtins_loaded() -> bool:
    return _LOADED
