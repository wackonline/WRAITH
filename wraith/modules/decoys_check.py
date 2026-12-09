"""Report when a decoy file is changed, deleted, or renamed. It does not fix it."""

from __future__ import annotations

from wraith.decoys import list_decoys, mark_decoy_seen, observe_decoy, original_fingerprint
from wraith.modules.base import ModuleContext, ModuleResult, WraithModule


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("host:decoys")
    ctx.require("findings:write")
    rows = ctx.decoy_records()
    alerts = 0
    for row in rows:
        current = observe_decoy(str(row["path"]))
        original = original_fingerprint(row)
        if current != original and current != row["last_seen"]:
            if current == "missing":
                title = "decoy missing or renamed"
                kind = "missing"
            else:
                title = "decoy changed"
                kind = "changed"
            ctx.record_finding(
                title=f"{title}: {row['path']}"[:160],
                summary=title,
                severity="high",
                evidence=f"path: {row['path']} | change: {kind}",
                source_module="decoys",
            )
            alerts += 1
        ctx.remember_decoy(int(row["id"]), current)
    if not rows:
        summary = "decoys baseline established (0 entries)"
    else:
        summary = f"decoys check: {alerts} changed, 0 added, 0 removed"
    ctx.log(summary)
    return ModuleResult(
        ok=True,
        summary=summary,
        data={"alerts": str(alerts), "items": str(len(rows))},
    )


DECOYS = WraithModule(
    name="decoys",
    description="Report when a decoy file is changed, deleted, or renamed.",
    required_permissions=frozenset({"host:decoys", "findings:write"}),
    run=_run,
    is_monitor_check=True,
)
