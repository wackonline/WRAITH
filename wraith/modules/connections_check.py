"""Report connections. It does not add or remove firewall rules."""

from __future__ import annotations

from wraith.actions.registry import evidence_fields
from wraith.modules.base import ModuleContext, ModuleResult, WraithModule
from wraith.monitor.connections import build_report, collect_connections, evidence_for


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("host:connections")
    ctx.require("findings:write")
    rows, programs = collect_connections()
    conn = ctx.connection_db()
    report = build_report(
        rows,
        programs,
        flagged=_flagged(conn),
        allow=ctx.connection_allow(),
        block=ctx.connection_block(),
        seen=_seen(conn),
        listeners=_listeners(conn),
        baseline_ready=_ready(conn),
    )
    for found in report["findings"]:
        ctx.record_finding(
            title=found["title"],
            summary=found["rule"],
            severity=found["severity"],
            evidence=evidence_for(found),
            source_module="connections",
        )
    _store(conn, report)
    summary = (
        f"connections check: {len(report['findings'])} reported, {len(rows)} rows"
    )
    ctx.log(summary)
    return ModuleResult(
        ok=True,
        summary=summary,
        data={"reported": str(len(report["findings"])), "rows": str(len(rows))},
    )


def _flagged(conn) -> set[str]:
    found = set()
    rows = conn.execute(
        "SELECT evidence FROM findings WHERE source_module = 'processes'"
    ).fetchall()
    for row in rows:
        exe = evidence_fields(row["evidence"] or "").get("exe", "")
        if exe:
            found.add(exe.replace("/", "\\").rstrip("\\").casefold())
    return found


def _seen(conn) -> set[tuple]:
    rows = conn.execute(
        "SELECT pid, created, remote_ip, remote_port, rule_name FROM connection_seen"
    ).fetchall()
    return {
        (int(row["pid"]), row["created"], row["remote_ip"], int(row["remote_port"]), row["rule_name"])
        for row in rows
    }


def _listeners(conn) -> set[tuple[str, int]]:
    rows = conn.execute("SELECT path, port FROM listener_baseline").fetchall()
    return {(row["path"].replace("/", "\\").rstrip("\\").casefold(), int(row["port"])) for row in rows}


def _ready(conn) -> bool:
    row = conn.execute(
        "SELECT value FROM connection_meta WHERE name = 'listeners'"
    ).fetchone()
    return row is not None and row["value"] == "ready"


def _store(conn, report: dict) -> None:
    from wraith.db import immediate

    with immediate(conn):
        if report["seen"]:
            conn.executemany(
                """
                INSERT OR IGNORE INTO connection_seen
                    (pid, created, remote_ip, remote_port, rule_name)
                VALUES (?, ?, ?, ?, ?)
                """,
                report["seen"],
            )
        if report["listeners"]:
            conn.executemany(
                "INSERT OR IGNORE INTO listener_baseline (path, port) VALUES (?, ?)",
                report["listeners"],
            )
        conn.execute(
            """
            INSERT INTO connection_meta (name, value) VALUES ('listeners', 'ready')
            ON CONFLICT(name) DO UPDATE SET value = 'ready'
            """
        )
        conn.execute("DELETE FROM connection_snapshot")
        for index, row in enumerate(report["snapshot"], start=1):
            conn.execute(
                """
                INSERT INTO connection_snapshot (id, program, remote, port, state)
                VALUES (?, ?, ?, ?, ?)
                """,
                (index, row["program"][:300], row["remote"][:80], int(row["port"]), row["state"][:32]),
            )


CONNECTIONS = WraithModule(
    name="connections",
    description="Report outbound connections and new listeners. It does not block them.",
    required_permissions=frozenset({"host:connections", "findings:write"}),
    run=_run,
    is_monitor_check=True,
)
