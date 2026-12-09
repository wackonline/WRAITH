"""Close one program named in a finding. A reused PID is never touched."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from wraith.actions.command import run_argv
from wraith.actions.refuse import ActionRefused, AdminRequired
from wraith.timeutil import utc_now

PROTECTED = frozenset(
    {
        "system",
        "registry",
        "smss",
        "csrss",
        "wininit",
        "winlogon",
        "services",
        "lsass",
        "svchost",
        "fontdrvhost",
        "dwm",
        "explorer",
    }
)


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    exe: str
    created: str
    name: str = ""
    elevated: bool = False
    username: str = ""


def taskkill_argv(pid: int, *, force: bool) -> list[str]:
    argv = ["taskkill", "/PID", str(int(pid))]
    if force:
        argv.append("/F")
    return argv


def process_basename(path: str) -> str:
    name = Path(path.replace("\\", "/")).name.casefold()
    if name.endswith(".exe"):
        name = name[:-4]
    return name


def is_protected(info: ProcessInfo) -> bool:
    names = {process_basename(info.exe), process_basename(info.name)}
    return bool(names & PROTECTED)


def is_wraith_process(info: ProcessInfo, *, own_pid: int) -> bool:
    if int(info.pid) == int(own_pid):
        return True
    folded = info.exe.replace("/", "\\").casefold()
    if "\\wraith\\" in folded or folded.endswith("\\wraith.exe"):
        return True
    if process_basename(info.name) == "wraith" or process_basename(info.exe) == "wraith":
        return True
    return False


def admin_reason(info: ProcessInfo, *, current_user: str) -> str:
    """Empty when this user can close the program without an administrator."""
    reasons: list[str] = []
    if info.elevated:
        reasons.append("elevated")
    user = info.username.strip()
    if user and user.casefold() != current_user.strip().casefold():
        reasons.append(f"as {user}")
    if not reasons:
        return ""
    return (
        "This program is running "
        + " and ".join(reasons)
        + ". An administrator window is required. "
        "Use Relaunch as admin so Windows can show the UAC prompt. "
        "Nothing was closed."
    )


def _same_process(info: ProcessInfo, *, exe: str, created: str) -> bool:
    return (
        os.path.normcase(info.exe) == os.path.normcase(exe)
        and info.created == created
    )


def close_program(
    *,
    pid: int,
    exe: str,
    created: str,
    lookup,
    force: bool = False,
    admin: bool = False,
    current_user: str = "",
    own_pid: int | None = None,
    runner=None,
) -> dict[str, str | bool]:
    """Ask one program to close. Returns whether it is still running."""
    if runner is None:
        runner = run_argv
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise ActionRefused("that PID is not usable. Nothing was closed.", result="pid")
    if not exe or not created:
        raise ActionRefused(
            "the finding does not name the program and its start time. Nothing was closed.",
            result="identity",
        )
    live = lookup(pid)
    if live is None:
        raise ActionRefused(
            "that program is no longer running. Nothing was closed.",
            result="missing",
        )
    if not _same_process(live, exe=exe, created=created):
        raise ActionRefused(
            "that PID now belongs to a different program. Nothing was closed.",
            result="pid_reused",
        )
    mine = os.getpid() if own_pid is None else own_pid
    if is_protected(live):
        raise ActionRefused(
            "that program is a core Windows process. Nothing was closed.",
            result="protected",
        )
    if is_wraith_process(live, own_pid=mine):
        raise ActionRefused(
            "that program is WRAITH. Nothing was closed.",
            result="protected",
        )
    user = current_user or os.environ.get("USERNAME", "") or "owner"
    reason = admin_reason(live, current_user=user)
    if reason and not admin:
        raise AdminRequired(reason)
    argv = taskkill_argv(pid, force=force)
    code, _out, _err = runner(argv)
    if code != 0 and not force:
        # A normal close can be refused by the program. The caller may offer /F.
        after = lookup(pid)
        still = after is not None and _same_process(after, exe=exe, created=created)
        if still:
            return _outcome(exe, still=True, forced=False)
        raise ActionRefused(
            "the program did not close. Nothing else was changed.",
            result="command",
        )
    after = lookup(pid)
    still = after is not None and _same_process(after, exe=exe, created=created)
    if code != 0 and not still:
        still = False
    if code != 0 and still:
        from wraith.errors import WraithError

        raise WraithError("the program did not close. Nothing else was changed.")
    return _outcome(exe, still=still, forced=force)


def _outcome(exe: str, *, still: bool, forced: bool) -> dict[str, str | bool]:
    name = Path(exe.replace("\\", "/")).name or exe
    if still:
        summary = (
            f"Asked {name} to close. The program is still running. "
            "This cannot be undone."
        )
    elif forced:
        summary = f"Forced {name} to close. This cannot be undone."
    else:
        summary = f"Asked {name} to close. This cannot be undone."
    return {
        "summary": summary,
        "still_running": still,
        "record": {
            "kind": "closeprogram",
            "exe": exe,
            "held_at": utc_now(),
        },
    }


def default_lookup(pid: int) -> ProcessInfo | None:
    """Read one process on Windows. Other systems refuse before anything is closed."""
    if sys.platform != "win32":
        raise ActionRefused(
            "Closing a program is available on Windows. Nothing was closed.",
            result="platform",
        )
    return _windows_lookup(pid)


def _windows_lookup(pid: int) -> ProcessInfo | None:
    import ctypes
    from ctypes import wintypes
    from datetime import datetime, timezone

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.OpenProcess(0x1000, False, int(pid))
    if not handle:
        if ctypes.get_last_error() == 5:
            raise ActionRefused(
                "could not confirm that program. Nothing was closed.",
                result="identity",
            )
        return None
    try:
        size = wintypes.DWORD(32768)
        buf = ctypes.create_unicode_buffer(32768)
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        if not kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            raise ActionRefused(
                "could not confirm that program. Nothing was closed.",
                result="identity",
            )
        exe = buf.value
        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        created = FILETIME()
        unused = FILETIME()
        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(FILETIME),
            ctypes.POINTER(FILETIME),
            ctypes.POINTER(FILETIME),
            ctypes.POINTER(FILETIME),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        if not kernel32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(unused), ctypes.byref(unused), ctypes.byref(unused)):
            raise ActionRefused(
                "could not confirm that program. Nothing was closed.",
                result="identity",
            )
        ticks = (int(created.dwHighDateTime) << 32) + int(created.dwLowDateTime)
        stamp = datetime.fromtimestamp(ticks / 10_000_000 - 11644473600, timezone.utc)
        created_text = stamp.strftime("%Y-%m-%dT%H:%M:%SZ")
        elevated, username = _token_facts(advapi32, kernel32, handle)
        return ProcessInfo(
            pid=int(pid),
            exe=exe,
            created=created_text,
            name=Path(exe).name,
            elevated=elevated,
            username=username,
        )
    finally:
        kernel32.CloseHandle(handle)


def _account_name(advapi32, token) -> str:
    import ctypes
    from ctypes import wintypes

    needed = wintypes.DWORD()
    advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
    if needed.value <= 0:
        raise ActionRefused(
            "could not confirm which account is running this program. Nothing was closed.",
            result="identity",
        )
    buf = ctypes.create_string_buffer(needed.value)
    returned = wintypes.DWORD()
    if not advapi32.GetTokenInformation(token, 1, buf, needed, ctypes.byref(returned)):
        raise ActionRefused(
            "could not confirm which account is running this program. Nothing was closed.",
            result="identity",
        )

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    sid = ctypes.cast(buf, ctypes.POINTER(SID_AND_ATTRIBUTES)).contents.Sid
    name = ctypes.create_unicode_buffer(256)
    domain = ctypes.create_unicode_buffer(256)
    name_len = wintypes.DWORD(256)
    domain_len = wintypes.DWORD(256)
    use = wintypes.DWORD()
    advapi32.LookupAccountSidW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.LookupAccountSidW.restype = wintypes.BOOL
    if not advapi32.LookupAccountSidW(
        None,
        sid,
        name,
        ctypes.byref(name_len),
        domain,
        ctypes.byref(domain_len),
        ctypes.byref(use),
    ):
        raise ActionRefused(
            "could not confirm which account is running this program. Nothing was closed.",
            result="identity",
        )
    if domain.value:
        return f"{domain.value}\\{name.value}"
    return name.value


def _token_facts(advapi32, kernel32, handle) -> tuple[bool, str]:
    """Best-effort elevation and account. A failure refuses the close later."""
    import ctypes
    from ctypes import wintypes

    token = wintypes.HANDLE()
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    if not advapi32.OpenProcessToken(handle, 0x0008, ctypes.byref(token)):
        raise ActionRefused(
            "could not confirm whether this program is elevated. Nothing was closed.",
            result="identity",
        )
    try:
        class TOKEN_ELEVATION(ctypes.Structure):
            _fields_ = [("TokenIsElevated", wintypes.DWORD)]

        elevation = TOKEN_ELEVATION()
        returned = wintypes.DWORD()
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        if not advapi32.GetTokenInformation(
            token, 20, ctypes.byref(elevation), ctypes.sizeof(elevation), ctypes.byref(returned)
        ):
            raise ActionRefused(
                "could not confirm whether this program is elevated. Nothing was closed.",
                result="identity",
            )
        return bool(elevation.TokenIsElevated), _account_name(advapi32, token)
    finally:
        kernel32.CloseHandle(token)
