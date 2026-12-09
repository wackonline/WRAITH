"""Desktop shortcut that opens the dashboard without a console window.

Windows writes a .lnk through WScript.Shell. If that fails, a .vbs file is
written instead. Both start pythonw when it is available. Other systems do
not write a shortcut.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from wraith.dashboard.window import icon_path
from wraith.errors import WraithError
from wraith.monitor.launch import dashboard_argv

SHORTCUT_NAME = "WRAITH Dashboard.lnk"
VBS_NAME = "WRAITH Dashboard.vbs"


def shortcut_spec(home: Path, *, interpreter: Path | None = None) -> dict[str, str]:
    argv = dashboard_argv(home)
    if interpreter is not None:
        argv[0] = str(interpreter)
    target = argv[0]
    arguments = " ".join(_quote_arg(part) for part in argv[1:])
    return {"target": target, "arguments": arguments, "name": SHORTCUT_NAME}


def _quote_arg(part: str) -> str:
    if part == "":
        return '""'
    if any(ch in part for ch in ' \t"'):
        return '"' + part.replace('"', "") + '"'
    return part


def _ps_quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def powershell_shortcut_script(
    lnk: Path, target: str, arguments: str, *, icon: str | None = None
) -> str:
    """PowerShell that creates a .lnk. WindowStyle 7 keeps it minimized."""
    lines = [
        "$shell = New-Object -ComObject WScript.Shell; ",
        f"$link = $shell.CreateShortcut({_ps_quote(str(lnk))}); ",
        f"$link.TargetPath = {_ps_quote(target)}; ",
        f"$link.Arguments = {_ps_quote(arguments)}; ",
        "$link.WindowStyle = 7; ",
    ]
    if icon:
        lines.append(f"$link.IconLocation = {_ps_quote(icon + ',0')}; ")
    lines.append("$link.Save()")
    return "".join(lines)


def vbs_launcher(target: str, arguments: str) -> str:
    """Hidden WScript fallback. Run style 0 does not show a window."""
    command = f'"{target}" {arguments}'.replace('"', '""')
    return (
        'Set shell = CreateObject("Wscript.Shell")\n'
        f'shell.Run "{command}", 0, False\n'
    )


def desktop_dir() -> Path:
    home = Path.home()
    for candidate in (home / "Desktop", home / "OneDrive" / "Desktop"):
        if candidate.is_dir():
            return candidate
    return home / "Desktop"


def create_shortcut(home: Path, *, desktop: Path | None = None) -> Path:
    """Write the shortcut. Non-Windows raises and writes nothing."""
    if sys.platform != "win32":
        raise WraithError(
            "desktop shortcuts are created on Windows. Nothing was written."
        )
    folder = desktop if desktop is not None else desktop_dir()
    folder.mkdir(parents=True, exist_ok=True)
    spec = shortcut_spec(home)
    lnk = folder / spec["name"]
    icon = str(icon_path()) if icon_path().is_file() else None
    script = powershell_shortcut_script(
        lnk, spec["target"], spec["arguments"], icon=icon
    )
    kwargs: dict = {
        "args": ["powershell", "-NoProfile", "-Command", script],
        "capture_output": True,
        "timeout": 30,
        "check": False,
    }
    kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        proc = subprocess.run(**kwargs)
    except (OSError, subprocess.TimeoutExpired):
        proc = None
    if proc is not None and proc.returncode == 0 and lnk.is_file():
        return lnk
    vbs = folder / VBS_NAME
    vbs.write_text(
        vbs_launcher(spec["target"], spec["arguments"]),
        encoding="utf-8",
        newline="\r\n",
    )
    return vbs
