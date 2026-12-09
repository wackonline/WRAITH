"""Hash configured paths and report changes. It does not modify those paths."""

from __future__ import annotations

from wraith.modules.base import ModuleContext, ModuleResult, WraithModule
from wraith.monitor.diff import apply_snapshot
from wraith.monitor.hashing import (
    collect_paths,
    default_watch_paths,
    resolve_configured_path,
)


def _paths(ctx: ModuleContext):
    configured = ctx.monitor_paths()
    if not configured:
        return default_watch_paths()
    home = ctx.monitor_home()
    return [resolve_configured_path(item, home=home) for item in configured]


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("host:files")
    ctx.require("findings:write")
    snapshot = collect_paths(_paths(ctx))
    return apply_snapshot(ctx, check="files", source_module="files", snapshot=snapshot)


FILES = WraithModule(
    name="files",
    description="Hash configured paths and report added, changed, or removed files.",
    required_permissions=frozenset({"host:files", "findings:write"}),
    run=_run,
    is_monitor_check=True,
)
