"""Read-only snapshot for the dashboard. It does not start checks."""

from __future__ import annotations

from wraith.actions.runner import list_runs, offline_active
from wraith.core.permissions import missing_permissions
from wraith.core.registry import get_module
from wraith.db.audit import verify_chain
from wraith.db.records import list_findings
from wraith.checks import CHECKS
from wraith.monitor.process import monitor_is_running

_FINDING_LIMIT = 100
_EVENT_LIMIT = 40


def _lockdown_view(conn) -> dict:
    try:
        from wraith.actions.lockdown import status_report

        return status_report(conn)
    except Exception:
        return {"active": False, "label": "lockdown: inactive", "steps": []}


def _selfcheck_report(home) -> str:
    from wraith.selfcheck.report import read_report

    text = read_report(home)
    if not text:
        return "No self-check report yet. Run self-check to write one. It only reads."
    return text[:20000]


def _monitor_stale(core) -> bool:
    from wraith.checks import CHECKS
    from wraith.monitor.health import monitor_health

    return bool(
        monitor_health(
            core.conn,
            interval_seconds=core.config.monitor_interval,
            check_names=CHECKS(),
        )["stale"]
    )


def _overview_text(core) -> str:
    try:
        from wraith.actions.overview import build_overview

        return build_overview(core)["text"]
    except Exception:
        return "defense: DISARMED\n"


def _defense_view(conn) -> dict:
    from wraith.actions.arming import read_state

    state = read_state(conn)
    return {
        "state": state["state"],
        "label": state["label"],
        "seconds_left": state["seconds_left"],
    }


def _connections(conn) -> list[dict]:
    try:
        rows = conn.execute(
            """
            SELECT program, remote, port, state
            FROM connection_snapshot
            ORDER BY id
            LIMIT 200
            """
        ).fetchall()
    except Exception:
        return []
    return [
        {
            "program": row["program"],
            "remote": row["remote"],
            "port": int(row["port"]),
            "state": row["state"],
        }
        for row in rows
    ]


def collect_view(core) -> dict:
    valid, detail, head = verify_chain(core.conn)
    check_names = CHECKS()
    last = core.conn.execute(
        f"""
        SELECT MAX(finished_at) AS ts
        FROM module_runs
        WHERE finished_at IS NOT NULL
          AND module_name IN ({", ".join("?" for _ in check_names)})
        """,
        check_names,
    ).fetchone()
    last_check = None if last is None or last["ts"] is None else str(last["ts"])
    checks = []
    for name in check_names:
        module = get_module(name)
        missing = missing_permissions(
            module.required_permissions, core.config.granted(name)
        )
        checks.append(
            {
                "name": name,
                "granted": not missing,
                "missing": missing,
            }
        )
    findings = []
    for row in reversed(list_findings(core.conn)):
        findings.append(
            {
                "id": int(row["id"]),
                "created_at": row["created_at"],
                "severity": row["severity"],
                "disposition": row["disposition"],
                "title": row["title"],
                "source": row["source_module"] or "",
                "evidence": row["evidence"] or "",
            }
        )
        if len(findings) >= _FINDING_LIMIT:
            break
    events = []
    rows = core.conn.execute(
        """
        SELECT id, ts, actor, action, target, detail
        FROM events
        ORDER BY id DESC
        LIMIT ?
        """,
        (_EVENT_LIMIT,),
    ).fetchall()
    for row in rows:
        events.append(
            {
                "id": int(row["id"]),
                "ts": row["ts"],
                "actor": row["actor"],
                "action": row["action"],
                "target": row["target"],
                "detail": row["detail"],
            }
        )
    runs = list_runs(core.conn)
    return {
        "owner": core.config.owner,
        "home": str(core.home),
        "monitor_running": monitor_is_running(core.home),
        "last_check": last_check,
        "monitor_stale": _monitor_stale(core),
        "checks": checks,
        "findings": findings,
        "action_runs": runs,
        "auto_log": [
            row
            for row in runs
            if row["status"] in {"dry_run", "skipped"} or row.get("automatic")
        ],
        "defense": _defense_view(core.conn),
        "overview": _overview_text(core),
        "connections": _connections(core.conn),
        "offline_active": offline_active(core.conn),
        "lockdown": _lockdown_view(core.conn),
        "selfcheck_report": _selfcheck_report(core.home),
        "audit_valid": valid,
        "audit_detail": detail,
        "audit_head": head,
        "events": events,
        "vault_exists": core.config.secrets_backend == "file",
    }
