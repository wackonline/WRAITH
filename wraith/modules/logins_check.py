"""Report sign-in changes a normal user can see. It does not elevate."""

from __future__ import annotations

from wraith.modules.base import ModuleContext, ModuleResult, WraithModule
from wraith.monitor.diff import apply_snapshot
from wraith.monitor.logins import collect_logins


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("host:logins")
    ctx.require("findings:write")
    snapshot = collect_logins()
    return apply_snapshot(
        ctx, check="logins", source_module="logins", snapshot=snapshot
    )


LOGINS = WraithModule(
    name="logins",
    description=(
        "Read current sign-in sessions and the last interactive user "
        "without administrator rights."
    ),
    required_permissions=frozenset({"host:logins", "findings:write"}),
    run=_run,
    is_monitor_check=True,
)
