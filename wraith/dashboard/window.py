"""Desktop window for the dashboard.

The window is pywebview on the Edge WebView2 runtime. Both are optional.
If either is missing, the caller opens the browser instead. Nothing here
needs an administrator account, and nothing here stops the monitor.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from wraith.dashboard.theme import BG

APP_ID = "WRAITH.Dashboard"
_WEBVIEW2_CLIENT = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
_CLIENT_KEY = r"Software\Microsoft\EdgeUpdate\Clients" + "\\" + _WEBVIEW2_CLIENT
_CLIENT_KEY_WOW = (
    r"Software\WOW6432Node\Microsoft\EdgeUpdate\Clients" + "\\" + _WEBVIEW2_CLIENT
)


def icon_path() -> Path:
    return Path(__file__).resolve().parent / "wraith.ico"


def pywebview_installed() -> bool:
    try:
        import webview  # noqa: F401
    except ImportError:
        return False
    return True


def webview2_runtime_present(
    *, roots: list[Path] | None = None, reg=None
) -> bool:
    """True when the Edge WebView2 runtime is installed for this user.

    Looks for the runtime files and, on Windows, reads the EdgeUpdate client
    key. It does not write the registry and does not elevate.
    """
    if roots is None and reg is None and sys.platform != "win32":
        return False
    search = list(roots) if roots is not None else _default_roots()
    for root in search:
        if not root.is_dir():
            continue
        try:
            children = list(root.iterdir())
        except OSError:
            continue
        for child in children:
            if (child / "msedgewebview2.exe").is_file():
                return True
    if reg is None:
        if sys.platform != "win32":
            return False
        try:
            import winreg as reg
        except ImportError:
            return False
    for hive_name, subkey in (
        ("HKCU", _CLIENT_KEY),
        ("HKLM", _CLIENT_KEY_WOW),
        ("HKLM", _CLIENT_KEY),
    ):
        hive = _hive(reg, hive_name)
        if hive is None:
            continue
        try:
            key = reg.OpenKey(hive, subkey, 0, reg.KEY_READ)
        except OSError:
            continue
        try:
            value, _typ = reg.QueryValueEx(key, "pv")
        except OSError:
            value = ""
        finally:
            reg.CloseKey(key)
        if str(value).strip():
            return True
    return False


def _default_roots() -> list[Path]:
    found: list[Path] = []
    for name in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        base = os.environ.get(name, "").strip()
        if base:
            found.append(Path(base) / "Microsoft" / "EdgeWebView" / "Application")
    return found


def _hive(reg, name: str):
    if name == "HKCU":
        return getattr(reg, "HKEY_CURRENT_USER", None)
    if name == "HKLM":
        return getattr(reg, "HKEY_LOCAL_MACHINE", None)
    return None


def frontend_choice(
    *, browser: bool, have_pywebview: bool, have_webview2: bool
) -> str:
    """Return ``window`` or ``browser``."""
    if browser:
        return "browser"
    if have_pywebview and have_webview2:
        return "window"
    return "browser"


def fallback_reason(
    *, browser: bool, have_pywebview: bool, have_webview2: bool
) -> str:
    if browser:
        return "Opening the dashboard in the browser."
    if not have_pywebview:
        return (
            "pywebview is not installed. Opening the browser instead. "
            "Install the window with: python -m pip install -e .[app]"
        )
    if not have_webview2:
        return "WebView2 runtime was not found. Opening the browser instead."
    return "Opening the WRAITH window."


def set_app_user_model_id(app_id: str = APP_ID) -> bool:
    """Ask Windows to group this process under its own taskbar icon.

    Other systems do nothing. This does not need an administrator.
    """
    if sys.platform != "win32":
        return False
    import ctypes

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.SetCurrentProcessExplicitAppUserModelID.argtypes = [ctypes.c_wchar_p]
    shell32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.HRESULT
    result = shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    return int(result) == 0


def apply_window_icon(title: str, ico: Path) -> None:
    """Set the title-bar icon. Windows only. Gives up after a short wait."""
    if sys.platform != "win32" or not ico.is_file():
        return
    import ctypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.FindWindowW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
    user32.FindWindowW.restype = ctypes.c_void_p
    user32.LoadImageW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_uint,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    user32.LoadImageW.restype = ctypes.c_void_p
    user32.SendMessageW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_size_t,
        ctypes.c_void_p,
    ]
    user32.SendMessageW.restype = ctypes.c_void_p
    hwnd = None
    for _ in range(10):
        hwnd = user32.FindWindowW(None, title)
        if hwnd:
            break
        time.sleep(0.1)
    if not hwnd:
        return
    image_icon = 1
    load_from_file = 0x00000010
    big = user32.LoadImageW(None, str(ico), image_icon, 32, 32, load_from_file)
    small = user32.LoadImageW(None, str(ico), image_icon, 16, 16, load_from_file)
    if big:
        user32.SendMessageW(hwnd, 0x0080, 1, big)
    if small:
        user32.SendMessageW(hwnd, 0x0080, 0, small)


def open_app_window(url: str, server) -> None:
    """Show the tokenized URL. Closing the window stops only ``server``."""
    import webview

    from wraith.dashboard.server import close_app_window

    set_app_user_model_id()
    window = webview.create_window(
        "WRAITH",
        url,
        width=980,
        height=740,
        background_color=BG,
        text_select=True,
    )

    def _closed() -> None:
        close_app_window(server)

    events = getattr(window, "events", None)
    if events is not None and hasattr(events, "closed"):
        events.closed += _closed

    def _decorate() -> None:
        apply_window_icon("WRAITH", icon_path())

    try:
        webview.start(_decorate, gui="edgechromium")
    except TypeError:
        webview.start(_decorate)
    close_app_window(server)
