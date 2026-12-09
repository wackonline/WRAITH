"""Per-user login startup. Off until the owner enables it.

The entry is the HKCU Run value named WRAITH. Enabling and disabling are
owner commands. The startup check only reads that key.
"""

from __future__ import annotations

from pathlib import Path

from wraith.errors import WraithError
from wraith.monitor.launch import windowless_interpreter

RUN_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = "WRAITH"


def login_command(home: Path) -> str:
    """Command line stored in the Run value.

    Uses pythonw.exe when it sits beside the current interpreter, so login
    does not open a console window. The entry is still off until the owner
    enables it.
    """
    python = str(windowless_interpreter())
    try:
        resolved = home.expanduser().resolve()
    except OSError:
        resolved = home.expanduser()
    default_home = (Path.home() / ".wraith").resolve()
    if resolved == default_home:
        return f'"{python}" -m wraith monitor start'
    return f'"{python}" -m wraith --home "{resolved}" monitor start'


def autostart_enabled(*, reg=None) -> bool:
    """True when the per-user Run value exists. Read only."""
    if reg is None:
        try:
            reg = _winreg()
        except WraithError:
            return False
    try:
        key = reg.OpenKey(reg.HKEY_CURRENT_USER, RUN_SUBKEY, 0, reg.KEY_READ)
    except FileNotFoundError:
        return False
    except OSError:
        return False
    try:
        reg.QueryValueEx(key, VALUE_NAME)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False
    finally:
        reg.CloseKey(key)


def _winreg():
    try:
        import winreg
    except ImportError as exc:
        raise WraithError(
            "per-user login startup uses the Windows registry. "
            "This system does not have the winreg module."
        ) from exc
    return winreg


def enable_login_entry(command: str, *, reg=None) -> None:
    if not command or any(ord(ch) < 32 for ch in command):
        raise WraithError("autostart command is empty. Nothing was changed.")
    reg = _winreg() if reg is None else reg
    key = reg.CreateKey(reg.HKEY_CURRENT_USER, RUN_SUBKEY)
    try:
        reg.SetValueEx(key, VALUE_NAME, 0, reg.REG_SZ, command)
    finally:
        reg.CloseKey(key)


def disable_login_entry(*, reg=None) -> None:
    reg = _winreg() if reg is None else reg
    try:
        key = reg.OpenKey(reg.HKEY_CURRENT_USER, RUN_SUBKEY, 0, reg.KEY_SET_VALUE)
    except FileNotFoundError as exc:
        raise WraithError("autostart is already off") from exc
    try:
        try:
            reg.DeleteValue(key, VALUE_NAME)
        except FileNotFoundError as exc:
            raise WraithError("autostart is already off") from exc
    finally:
        reg.CloseKey(key)
