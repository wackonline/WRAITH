"""Built-in observation: this process and this data directory. It changes nothing."""

from __future__ import annotations

import os
import platform
import stat
import sys
from pathlib import Path

from wraith.modules.base import ModuleContext, ModuleResult, WraithModule


def _directory_bytes(path: Path) -> int:
    total = 0
    for dirpath, _dirnames, filenames in os.walk(path):
        for name in filenames:
            file_path = Path(dirpath) / name
            try:
                info = file_path.lstat()
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
    return total


def _memory() -> dict[str, str]:
    try:
        import resource
    except ImportError:
        return {"rss_raw": "unavailable", "rss_raw_meaning": "unavailable"}
    raw = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    # Linux reports kilobytes. macOS reports bytes. Windows has no resource module.
    if sys.platform == "darwin":
        meaning = "bytes"
    else:
        meaning = "kilobytes"
    return {"rss_raw": str(raw), "rss_raw_meaning": meaning}


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("self:read")
    home = ctx.data_dir()
    mode = stat.S_IMODE(home.stat().st_mode)
    if os.name == "posix":
        others = "yes" if mode & 0o007 else "no"
        group = "yes" if mode & 0o070 else "no"
    else:
        others = "unknown"
        group = "unknown"
    usage = home.stat()
    try:
        import shutil

        free = str(shutil.disk_usage(home).free)
    except OSError:
        free = "unavailable"
    data = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "pid": str(os.getpid()),
        **_memory(),
        "data_dir": str(home),
        "data_dir_mode": format(mode, "04o"),
        "writable_by_user": "yes" if os.access(home, os.W_OK) else "no",
        "group_has_access": group,
        "others_have_access": others,
        "config_present": "yes" if (home / "config.json").is_file() else "no",
        "database_present": "yes" if (home / "wraith.db").is_file() else "no",
        "data_dir_bytes": str(_directory_bytes(home)),
        "volume_free_bytes": free,
        "data_dir_uid": str(usage.st_uid),
    }
    ctx.log("self-check completed")
    return ModuleResult(ok=True, summary="self-check completed", data=data)


SELF_CHECK = WraithModule(
    name="self_check",
    description="Report this process's resource use and the data directory's permissions.",
    required_permissions=frozenset({"self:read"}),
    run=_run,
)
