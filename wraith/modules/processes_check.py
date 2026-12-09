"""Report risky processes. It does not close them or change files."""

from __future__ import annotations

from wraith.modules.base import ModuleContext, ModuleResult, WraithModule
from wraith.monitor.processes import (
    build_findings,
    collect_processes,
    evidence_for,
    file_fingerprint,
    load_cache,
    load_seen,
    query_signatures,
    store_cache,
    store_seen,
)


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("host:processes")
    ctx.require("findings:write")
    processes = collect_processes()
    allow = ctx.process_allow()
    conn = ctx.process_db()
    seen = load_seen(conn)

    def cache_get(path: str, size: int, mtime_ns: int) -> str | None:
        found = load_cache(conn, [(path, size, mtime_ns)])
        return found.get((path, int(size), int(mtime_ns)))

    def signer(paths: list[str]) -> dict[str, str]:
        return query_signatures(paths)

    findings, new_seen, cache_rows = build_findings(
        processes,
        env=ctx.process_env(),
        allow=allow,
        seen=seen,
        cache_get=cache_get,
        signer=signer,
        fingerprint=file_fingerprint,
    )
    for found in findings:
        ctx.record_finding(
            title=found["title"],
            summary=found["rule"],
            severity=found["severity"],
            evidence=evidence_for(found),
            source_module="processes",
        )
    store_seen(conn, new_seen)
    store_cache(conn, cache_rows)
    summary = f"processes check: {len(findings)} reported, {len(processes)} seen"
    ctx.log(summary)
    return ModuleResult(
        ok=True,
        summary=summary,
        data={"reported": str(len(findings)), "processes": str(len(processes))},
    )


PROCESSES = WraithModule(
    name="processes",
    description="Report processes running from temp folders or without a valid signature.",
    required_permissions=frozenset({"host:processes", "findings:write"}),
    run=_run,
    is_monitor_check=True,
)
