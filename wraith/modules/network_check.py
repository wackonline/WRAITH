"""Report new listeners and connections from processes not seen before."""

from __future__ import annotations

from wraith.modules.base import ModuleContext, ModuleResult, WraithModule
from wraith.monitor.diff import apply_snapshot
from wraith.monitor.network import collect_network
from wraith.monitor.snapshot import Snapshot


def _with_known_processes(snapshot: Snapshot, previous: dict[str, str]) -> Snapshot:
    """Keep process names that were already observed. Listeners still come and go."""
    if snapshot.retain:
        return snapshot
    items = dict(snapshot.items)
    for key, value in previous.items():
        if key.startswith("proc:") and key not in items:
            items[key] = value
    return Snapshot(
        items=items,
        details=snapshot.details,
        errors=snapshot.errors,
        retain=snapshot.retain,
    )


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("host:network")
    ctx.require("findings:write")
    snapshot = collect_network()
    established, previous = ctx.baseline("network")
    if established:
        snapshot = _with_known_processes(snapshot, previous)
    return apply_snapshot(
        ctx, check="network", source_module="network", snapshot=snapshot
    )


NETWORK = WraithModule(
    name="network",
    description=(
        "Read listening ports and established connections, and report new "
        "listeners or processes that were not seen before."
    ),
    required_permissions=frozenset({"host:network", "findings:write"}),
    run=_run,
    is_monitor_check=True,
)
