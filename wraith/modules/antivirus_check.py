"""Report when Windows Defender real-time protection is off. Read only."""

from __future__ import annotations

from wraith.modules.base import ModuleContext, ModuleResult, WraithModule
from wraith.monitor.antivirus import collect_antivirus
from wraith.monitor.diff import apply_snapshot
from wraith.monitor.snapshot import Snapshot

_RTP = "av:RealTimeProtectionEnabled"
_NOTED = "av:rtp-noted"


def _note_if_still_off(
    snapshot: Snapshot, *, established: bool, previous: dict[str, str]
) -> Snapshot:
    """One finding after a baseline that was already off, then stay quiet.

    A later change from on to off is a normal baseline difference. The note
    is how a laptop that was already unprotected gets a single finding on the
    next check without one on every later check.
    """
    if snapshot.retain:
        return snapshot
    items = dict(snapshot.items)
    if (
        established
        and items.get(_RTP) == "false"
        and previous.get(_RTP) == "false"
        and _NOTED not in previous
    ):
        items[_NOTED] = "off"
    elif previous.get(_NOTED) == "off":
        items[_NOTED] = "off"
    if items == snapshot.items:
        return snapshot
    return Snapshot(
        items=items,
        details=snapshot.details,
        errors=snapshot.errors,
        retain=snapshot.retain,
    )


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("host:antivirus")
    ctx.require("findings:write")
    snapshot = collect_antivirus()
    established, previous = ctx.baseline("antivirus")
    snapshot = _note_if_still_off(
        snapshot, established=established, previous=previous
    )
    result = apply_snapshot(
        ctx, check="antivirus", source_module="antivirus", snapshot=snapshot
    )
    if (
        result.data.get("baseline") == "established"
        and snapshot.items.get(_RTP) == "false"
    ):
        return ModuleResult(
            ok=result.ok,
            summary=result.summary + "; real-time protection is off",
            data=result.data,
        )
    return result


ANTIVIRUS = WraithModule(
    name="antivirus",
    description=(
        "Read Windows Defender status and report when real-time protection is off."
    ),
    required_permissions=frozenset({"host:antivirus", "findings:write"}),
    run=_run,
    is_monitor_check=True,
)
