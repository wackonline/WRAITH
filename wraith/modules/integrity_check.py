"""Report changes to WRAITH's own files, audit log, and database. It does not modify them."""

from __future__ import annotations

from wraith.modules.base import ModuleContext, ModuleResult, WraithModule
from wraith.monitor.integrity import package_root, run_check


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("host:integrity")
    ctx.require("findings:write")
    result = run_check(
        ctx.integrity_db(),
        home=ctx.monitor_home(),
        every_cycles=ctx.integrity_every(),
        package=package_root(),
    )
    for found in result["findings"]:
        ctx.record_finding(
            title=found["title"],
            summary=found["summary"],
            severity=found["severity"],
            evidence=found["evidence"],
            source_module="integrity",
        )
    ctx.log(result["summary"])
    return ModuleResult(ok=True, summary=result["summary"], data=result["data"])


INTEGRITY = WraithModule(
    name="integrity",
    description="Report changes to WRAITH's files, audit log, and database. Does not modify them.",
    required_permissions=frozenset({"host:integrity", "findings:write"}),
    run=_run,
    is_monitor_check=True,
)
