"""How to start the monitor without a console window.

``pythonw.exe`` is the Windows interpreter that does not open a console.
When it is not next to the current interpreter, the normal interpreter is used.
"""

from __future__ import annotations

import sys
from pathlib import Path


def windowless_interpreter() -> Path:
    current = Path(sys.executable)
    if current.name.lower() == "pythonw.exe":
        return current
    sibling = current.with_name("pythonw.exe")
    if sibling.is_file():
        return sibling
    return current


def monitor_argv(home: Path) -> list[str]:
    """Argument list for a windowless ``wraith monitor start``."""
    return [
        str(windowless_interpreter()),
        "-m",
        "wraith",
        "--home",
        str(home),
        "monitor",
        "start",
    ]


def dashboard_argv(home: Path) -> list[str]:
    return [
        str(windowless_interpreter()),
        "-m",
        "wraith",
        "--home",
        str(home),
        "dashboard",
    ]
