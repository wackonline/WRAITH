"""Read startup entries and report changes. It does not modify them."""

from __future__ import annotations

from wraith.modules.base import ModuleContext, ModuleResult, WraithModule
from wraith.monitor.diff import apply_snapshot
from wraith.monitor.startup import collect_startup


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("host:startup")
    ctx.require("findings:write")
    snapshot = collect_startup()
    return apply_snapshot(
        ctx, check="startup", source_module="startup", snapshot=snapshot
    )


STARTUP = WraithModule(
    name="startup",
    description=(
        "Read Run and RunOnce, Startup folders, and scheduled tasks, "
        "and report added, changed, or removed entries."
    ),
    required_permissions=frozenset({"host:startup", "findings:write"}),
    run=_run,
    is_monitor_check=True,
)
