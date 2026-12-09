"""Administrator check and an explicit relaunch. Nothing elevates by itself."""

from __future__ import annotations

import sys
from collections.abc import Callable


def is_user_admin(*, checker: Callable | None = None) -> bool:
    """True when this process is elevated.

    On Windows this is shell32.IsUserAnAdmin. Other systems are not elevated
    unless a test passes a checker. The check does not change privileges.
    """
    if checker is not None:
        return bool(checker())
    if sys.platform != "win32":
        return False
    import ctypes

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.IsUserAnAdmin.restype = ctypes.c_int
    return bool(shell32.IsUserAnAdmin())


def admin_required_message(action_name: str) -> str:
    return (
        f"{action_name} needs an administrator. "
        "Use Relaunch as admin so Windows can show the UAC prompt. "
        "Nothing was changed."
    )


def relaunch_plan() -> dict[str, str | int]:
    """Arguments for ShellExecuteW. The verb is runas so the user sees UAC."""
    return {
        "verb": "runas",
        "file": sys.executable,
        "params": "-m wraith app",
        "show": 1,
    }


def relaunch_as_admin(*, runner=None) -> str:
    """Ask Windows to start an elevated window. Other systems do not start one."""
    from wraith.errors import WraithError

    plan = relaunch_plan()
    if sys.platform != "win32":
        raise WraithError(
            "Relaunch as admin is available on Windows. Nothing was started."
        )
    if runner is None:
        runner = _shell_execute
    code = int(runner(plan))
    if code <= 32:
        raise WraithError(
            "Windows did not start an elevated WRAITH. Nothing was changed."
        )
    return "Windows is asking for administrator approval."


def _shell_execute(plan: dict) -> int:
    import ctypes

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = ctypes.c_void_p
    result = shell32.ShellExecuteW(
        None,
        str(plan["verb"]),
        str(plan["file"]),
        str(plan["params"]),
        None,
        int(plan["show"]),
    )
    return int(result)
