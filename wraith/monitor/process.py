"""PID file and stop file for the foreground monitor.

Stop never signals the process. The running monitor sees the stop file and
exits. On Windows, ``os.kill(pid, 0)`` would terminate the process, so the
alive check uses a query handle instead.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from wraith.errors import WraithError

PID_FILENAME = "monitor.pid"
STOP_FILENAME = "monitor.stop"


def pid_path(home: Path) -> Path:
    return home / PID_FILENAME


def stop_path(home: Path) -> Path:
    return home / STOP_FILENAME


def read_pid(home: Path) -> int | None:
    path = pid_path(home)
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not text.isdigit():
        return None
    pid = int(text)
    if pid <= 0:
        return None
    return pid


def process_alive(pid: int) -> bool:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if sys.platform == "win32":
        return _windows_alive(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _windows_alive(pid: int) -> bool:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    # PROCESS_QUERY_LIMITED_INFORMATION. This does not terminate the process.
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if handle:
        kernel32.CloseHandle(handle)
        return True
    # ERROR_ACCESS_DENIED means the process exists and this user cannot open it.
    return ctypes.get_last_error() == 5


def _write_private(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def monitor_is_running(home: Path) -> bool:
    pid = read_pid(home)
    return pid is not None and process_alive(pid)


def acquire_pid(home: Path) -> None:
    """Create the pid file or refuse when a live monitor already holds it."""
    path = pid_path(home)
    existing = read_pid(home)
    if existing is not None and process_alive(existing):
        raise WraithError(
            "monitor is already running. Stop it with: wraith monitor stop"
        )
    if path.exists():
        path.unlink()
    stop = stop_path(home)
    if stop.exists():
        stop.unlink()
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError as exc:
        raise WraithError(
            "monitor is already running. Stop it with: wraith monitor stop"
        ) from exc
    try:
        os.write(descriptor, f"{os.getpid()}\n".encode("ascii"))
    finally:
        os.close(descriptor)
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def release_pid(home: Path) -> None:
    path = pid_path(home)
    if read_pid(home) == os.getpid():
        path.unlink(missing_ok=True)


def stop_requested(home: Path) -> bool:
    return stop_path(home).is_file()


def request_stop(home: Path) -> int:
    """Ask a live monitor to exit. Returns its pid. Does not signal it."""
    pid = read_pid(home)
    if pid is None or not process_alive(pid):
        path = pid_path(home)
        if path.exists():
            path.unlink()
        raise WraithError("monitor is not running")
    _write_private(stop_path(home), "stop\n")
    return pid


def clear_stop(home: Path) -> None:
    path = stop_path(home)
    if path.exists():
        path.unlink()
