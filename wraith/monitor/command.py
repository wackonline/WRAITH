"""Run one local read-only command and decode its output.

Callers pass the exact argument list. This helper does not use a shell and
does not add elevation flags.
"""

from __future__ import annotations

import subprocess
import sys

from wraith.errors import WraithError


def decode_output(data: bytes) -> str:
    if not data:
        return ""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def run_capture(args: tuple[str, ...] | list[str], *, timeout: int = 30) -> tuple[int, str, str]:
    """Return (returncode, stdout, stderr). A missing program raises WraithError."""
    kwargs: dict = {
        "args": list(args),
        "capture_output": True,
        "timeout": timeout,
        "check": False,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        proc = subprocess.run(**kwargs)
    except OSError as exc:
        raise WraithError("command could not be started") from exc
    except subprocess.TimeoutExpired as exc:
        raise WraithError("command timed out") from exc
    return proc.returncode, decode_output(proc.stdout or b""), decode_output(proc.stderr or b"")
