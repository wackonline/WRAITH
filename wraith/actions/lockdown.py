"""Lockdown: close flagged programs, block them, then go offline.

Restore turns on exactly the adapters this lockdown turned off and removes
only the WRAITH- rules this lockdown added. Closed programs stay closed.
Windows Defender is not changed. Nothing here leaves this computer.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from wraith.actions.admin import admin_required_message, is_user_admin
from wraith.actions.registry import evidence_fields
from wraith.db import immediate
from wraith.db.audit import append_event
from wraith.db.records import add_finding
from wraith.errors import WraithError
from wraith.timeutil import utc_now

CONFIRM = "LOCKDOWN"
LIMIT = timedelta(minutes=30)
_STAMP = "%Y-%m-%dT%H:%M:%SZ"


def confirm_lockdown(typed: str | None, *, yes: bool) -> None:
    if yes:
        return
    if (typed or "").strip() != CONFIRM:
        raise WraithError("Type LOCKDOWN to start lockdown. Nothing was changed.")


def collect_targets(conn, blocklist: tuple[str, ...]) -> dict:
    """Programs with an open high process or connection finding, plus the blocklist."""
    programs: list[dict] = []
    seen: set[tuple[int, str, str]] = set()
    rows = conn.execute(
        """
        SELECT evidence FROM findings
        WHERE severity = 'high'
          AND source_module IN ('processes', 'connections')
        ORDER BY id
        """
    ).fetchall()
    for row in rows:
        fields = evidence_fields(row["evidence"] or "")
        exe = fields.get("exe") or fields.get("program") or ""
        created = fields.get("created") or ""
        try:
            pid = int(fields.get("pid") or "")
        except ValueError:
            continue
        if pid <= 0 or not exe or not created:
            continue
        key = (pid, created, exe.casefold())
        if key in seen:
            continue
        seen.add(key)
        programs.append({"pid": pid, "exe": exe, "created": created})
    addresses = [str(item).strip() for item in blocklist if str(item).strip()]
    return {"programs": programs, "addresses": addresses}


def describe_plan(core) -> list[str]:
    """The three steps, in order, as they would run. This changes nothing."""
    targets = collect_targets(core.conn, tuple(core.config.connection_block_remote))
    lines: list[str] = []
    if targets["programs"]:
        for item in targets["programs"]:
            lines.append(f"would have closed {item['exe']} pid {item['pid']}")
    else:
        lines.append("would have closed no programs")
    if targets["programs"] or targets["addresses"]:
        for item in targets["programs"]:
            lines.append(f"would have blocked program {item['exe']}")
        for address in targets["addresses"]:
            lines.append(f"would have blocked {address}")
    else:
        lines.append("would have added no firewall rules")
    lines.append("would have turned network adapters off")
    return lines


def record_dry_plan(core, finding: dict) -> None:
    """Store the full plan. No program is closed and no adapter is changed."""
    finding_id = int(finding["id"])
    for index, line in enumerate(describe_plan(core), start=1):
        summary = f"would have run lockdown step {index} on finding {finding_id}: {line}"
        with immediate(core.conn):
            core.conn.execute(
                """
                INSERT INTO action_runs (
                    action_name, finding_id, status, summary, undo_token,
                    undo_json, created_at
                ) VALUES ('lockdown', ?, 'dry_run', ?, '', ?, ?)
                """,
                (
                    finding_id,
                    summary[:400],
                    json.dumps({"dry_run": True, "step": index, "plan": line}, sort_keys=True),
                    utc_now(),
                ),
            )
        append_event(
            core.conn,
            actor="owner",
            action="defense.dryrun",
            target="lockdown",
            detail=json.dumps(
                {
                    "action": "lockdown",
                    "finding_id": finding_id,
                    "result": "would_run",
                    "step": line[:300],
                },
                sort_keys=True,
            ),
        )


def automatic_gate(core, *, admin: bool | None) -> tuple[str, str] | None:
    """None when an automatic lockdown may run. Otherwise (code, reason)."""
    if "action:offline" not in core.config.granted("actions"):
        return (
            "not_granted",
            "offline is not granted. "
            "Grant it with: wraith module grant actions action:offline. "
            "Nothing was changed.",
        )
    if not core.config.action_auto_offline:
        return (
            "auto_off",
            "automatic offline is off. An automatic lockdown needs that "
            "setting, which is turned on with --i-understand. Nothing was changed.",
        )
    if _within_limit(core.conn):
        return (
            "rate_limit",
            "an automatic lockdown already ran in the last 30 minutes. "
            "Nothing was changed.",
        )
    elevated = is_user_admin() if admin is None else bool(admin)
    if not elevated:
        return ("needs_admin", admin_required_message("lockdown"))
    return None


def start_lockdown(
    core,
    *,
    admin: bool | None = None,
    automatic: bool = False,
    finding_id: int | None = None,
    lookup=None,
    current_user: str = "",
    reason: str = "manual",
) -> dict:
    """Run close, then firewall, then offline. A failed step does not stop the next."""
    elevated = is_user_admin() if admin is None else bool(admin)
    if not elevated:
        append_event(
            core.conn,
            actor="owner",
            action="action.refused",
            target="lockdown",
            detail=json.dumps(
                {"action": "lockdown", "result": "needs_admin"},
                sort_keys=True,
            ),
        )
        raise WraithError(admin_required_message("lockdown"))
    targets = collect_targets(core.conn, tuple(core.config.connection_block_remote))
    with immediate(core.conn):
        cursor = core.conn.execute(
            """
            INSERT INTO lockdowns (
                status, started_at, reason, finding_id, automatic, closed_json
            ) VALUES ('active', ?, ?, ?, ?, '[]')
            """,
            (utc_now(), reason[:200], finding_id, 1 if automatic else 0),
        )
        lock_id = int(cursor.lastrowid)
    steps = [
        _close_step(
            core,
            lock_id,
            targets["programs"],
            admin=elevated,
            lookup=lookup,
            current_user=current_user,
            finding_id=finding_id,
        ),
        _firewall_step(
            core,
            lock_id,
            targets,
            admin=elevated,
            finding_id=finding_id,
        ),
        _offline_step(core, lock_id, admin=elevated, finding_id=finding_id),
    ]
    failed = [step for step in steps if step["status"] != "done"]
    if automatic:
        add_finding(
            core.conn,
            title=f"automatic action ran: lockdown {lock_id}",
            severity="high",
            disposition="verified",
            evidence=f"lockdown: {lock_id}",
            source_module="actions",
        )
    append_event(
        core.conn,
        actor="owner",
        action="lockdown.start",
        target=str(lock_id),
        detail=json.dumps(
            {
                "lockdown": lock_id,
                "automatic": automatic,
                "failed": [step["step_name"] for step in failed],
            },
            sort_keys=True,
        ),
    )
    lines = [f"Lockdown {lock_id} finished."]
    for step in steps:
        lines.append(f"{step['step_name']}: {step['status']}. {step['summary']}")
    if failed:
        lines.append("Some steps failed. Restore can undo the steps that ran.")
    return {
        "id": lock_id,
        "ok": not failed,
        "message": "\n".join(lines),
        "steps": steps,
    }


def restore_lockdown(core, *, admin: bool | None = None) -> str:
    """Undo offline, then this lockdown's firewall rules. Safe to run twice."""
    row = core.conn.execute(
        """
        SELECT id, closed_json FROM lockdowns
        WHERE status = 'active'
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()
    if row is None:
        return "Lockdown is not active. Nothing was changed."
    lock_id = int(row["id"])
    steps = core.conn.execute(
        """
        SELECT step_name, undo_json FROM lockdown_steps
        WHERE lockdown_id = ?
        ORDER BY position DESC
        """,
        (lock_id,),
    ).fetchall()
    from wraith.actions.runner import undo

    failures: list[str] = []
    removed: list[str] = []
    for step in steps:
        if step["step_name"] == "close":
            continue
        try:
            payload = json.loads(step["undo_json"] or "{}")
        except json.JSONDecodeError:
            payload = {}
        for run_id in reversed([int(item) for item in payload.get("run_ids", [])]):
            try:
                message = undo(core, run_id, admin=admin)
            except WraithError as exc:
                text = str(exc)
                if "cannot be undone" in text or "not in the list" in text:
                    continue
                failures.append(text)
                continue
            if "Restored WRAITH-" in message:
                removed.append(message.replace("Restored ", "").strip("."))
    if failures:
        detail = " ".join(failures)
        return f"Lockdown {lock_id} restore did not finish. {detail}"
    with immediate(core.conn):
        core.conn.execute(
            """
            UPDATE lockdowns
            SET status = 'restored', restored_at = ?
            WHERE id = ?
            """,
            (utc_now(), lock_id),
        )
    append_event(
        core.conn,
        actor="owner",
        action="lockdown.restore",
        target=str(lock_id),
        detail=json.dumps({"lockdown": lock_id, "rules": removed}, sort_keys=True),
    )
    closed = _closed_names(row["closed_json"])
    listed = ", ".join(closed) if closed else "none"
    return (
        f"Lockdown {lock_id} restored. "
        f"Closed programs left closed: {listed}."
    )


def active_lockdown(conn) -> int | None:
    row = conn.execute(
        """
        SELECT id FROM lockdowns
        WHERE status = 'active'
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()
    if row is None:
        return None
    return int(row["id"])


def status_report(conn) -> dict:
    row = conn.execute(
        """
        SELECT id, status, started_at FROM lockdowns
        WHERE status = 'active'
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()
    if row is None:
        return {"active": False, "label": "lockdown: inactive", "steps": []}
    steps = [
        {
            "step_name": item["step_name"],
            "status": item["status"],
            "summary": item["summary"],
        }
        for item in conn.execute(
            """
            SELECT step_name, status, summary
            FROM lockdown_steps
            WHERE lockdown_id = ?
            ORDER BY position
            """,
            (int(row["id"]),),
        )
    ]
    return {
        "active": True,
        "id": int(row["id"]),
        "started": row["started_at"],
        "label": "lockdown: active",
        "steps": steps,
    }


def status_text(conn) -> str:
    report = status_report(conn)
    if not report["active"]:
        return "lockdown: inactive\n"
    lines = [
        "lockdown: active",
        f"id: {report['id']}",
        f"started: {report['started']}",
        "steps:",
    ]
    for step in report["steps"]:
        lines.append(f"  {step['step_name']}: {step['status']}. {step['summary']}")
    return "\n".join(lines) + "\n"


def _within_limit(conn, *, now: datetime | None = None) -> bool:
    row = conn.execute(
        """
        SELECT started_at FROM lockdowns
        WHERE automatic = 1
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()
    if row is None:
        return False
    started = datetime.strptime(row["started_at"], _STAMP).replace(tzinfo=timezone.utc)
    current = now or datetime.now(timezone.utc)
    return current - started < LIMIT


def _close_step(core, lock_id: int, programs: list[dict], **kwargs) -> dict:
    from wraith.actions.runner import perform

    closed: list[str] = []
    failed: list[str] = []
    if not programs:
        summary = "no programs with an open high finding"
        _save_step(core.conn, lock_id, 1, "close", "done", summary, {"closed": [], "run_ids": []})
        return {"step_name": "close", "status": "done", "summary": summary}
    for item in programs:
        name = Path(item["exe"]).name
        try:
            message = perform(
                core,
                "closeprogram",
                finding_id=kwargs.get("finding_id"),
                pid=int(item["pid"]),
                exe=item["exe"],
                created=item["created"],
                lookup=kwargs.get("lookup"),
                current_user=kwargs.get("current_user") or "",
                admin=kwargs.get("admin"),
                force=False,
                automatic=False,
            )
        except WraithError as exc:
            failed.append(f"{name}: {exc}")
            continue
        if "still running" in message.casefold():
            failed.append(f"{name}: still running")
            continue
        closed.append(name)
    summary = _join_result("Closed", closed, failed)
    status = "failed" if failed else "done"
    _save_step(
        core.conn,
        lock_id,
        1,
        "close",
        status,
        summary,
        {"closed": closed, "failed": failed, "run_ids": []},
    )
    with immediate(core.conn):
        core.conn.execute(
            "UPDATE lockdowns SET closed_json = ? WHERE id = ?",
            (json.dumps(closed), lock_id),
        )
    return {"step_name": "close", "status": status, "summary": summary}


def _firewall_step(core, lock_id: int, targets: dict, **kwargs) -> dict:
    from wraith.actions.runner import perform

    programs = targets["programs"]
    addresses = targets["addresses"]
    if not programs and not addresses:
        summary = "no programs or blocklisted addresses"
        _save_step(
            core.conn, lock_id, 2, "firewall", "done", summary, {"run_ids": []}
        )
        return {"step_name": "firewall", "status": "done", "summary": summary}
    run_ids: list[int] = []
    blocked: list[str] = []
    failed: list[str] = []
    for item in programs:
        name = Path(item["exe"]).name
        run_id, error = _one_rule(
            core,
            perform,
            finding_id=kwargs.get("finding_id"),
            admin=kwargs.get("admin"),
            program=item["exe"],
        )
        if error:
            failed.append(f"{name}: {error}")
            continue
        if run_id is not None:
            run_ids.append(run_id)
        blocked.append(name)
    for address in addresses:
        run_id, error = _one_rule(
            core,
            perform,
            finding_id=kwargs.get("finding_id"),
            admin=kwargs.get("admin"),
            remote_ip=address,
            networks=True,
        )
        if error:
            failed.append(f"{address}: {error}")
            continue
        if run_id is not None:
            run_ids.append(run_id)
        blocked.append(address)
    summary = _join_result("Blocked", blocked, failed)
    status = "failed" if failed else "done"
    _save_step(
        core.conn,
        lock_id,
        2,
        "firewall",
        status,
        summary,
        {"run_ids": run_ids},
    )
    return {"step_name": "firewall", "status": status, "summary": summary}


def _offline_step(core, lock_id: int, **kwargs) -> dict:
    from wraith.actions.runner import perform

    before = _max_run(core.conn)
    try:
        message = perform(
            core,
            "offline",
            finding_id=kwargs.get("finding_id"),
            admin=kwargs.get("admin"),
            automatic=False,
        )
    except WraithError as exc:
        summary = str(exc)
        _save_step(core.conn, lock_id, 3, "offline", "failed", summary, {"run_ids": []})
        return {"step_name": "offline", "status": "failed", "summary": summary}
    after = _max_run(core.conn)
    run_ids = [after] if after != before else []
    summary = message
    _save_step(core.conn, lock_id, 3, "offline", "done", summary, {"run_ids": run_ids})
    return {"step_name": "offline", "status": "done", "summary": summary}


def _one_rule(core, perform, **kwargs) -> tuple[int | None, str]:
    before = _max_run(core.conn)
    try:
        perform(
            core,
            "firewallrule",
            finding_id=kwargs.get("finding_id"),
            admin=kwargs.get("admin"),
            remote_ip=kwargs.get("remote_ip") or "",
            program=kwargs.get("program") or "",
            direction="out",
            force=False,
            gateway="",
            networks=bool(kwargs.get("networks")),
            automatic=False,
        )
    except WraithError as exc:
        return None, str(exc)
    after = _max_run(core.conn)
    if after == before:
        return None, "the firewall rule was not recorded"
    return after, ""


def _save_step(conn, lock_id: int, position: int, name: str, status: str, summary: str, payload: dict) -> None:
    with immediate(conn):
        conn.execute(
            """
            INSERT INTO lockdown_steps (
                lockdown_id, position, step_name, status, summary, undo_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (lock_id, position, name, status, summary[:400], json.dumps(payload, sort_keys=True)),
        )


def _max_run(conn) -> int:
    row = conn.execute("SELECT COALESCE(MAX(id), 0) AS n FROM action_runs").fetchone()
    return int(row["n"])


def _join_result(label: str, done: list[str], failed: list[str]) -> str:
    parts: list[str] = []
    if done:
        parts.append(f"{label} {', '.join(done)}.")
    if failed:
        parts.append("Failed: " + "; ".join(failed))
    if not parts:
        parts.append(f"{label} nothing.")
    return " ".join(parts)


def _closed_names(raw: str) -> list[str]:
    try:
        parsed = json.loads(raw or "[]")
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, list):
        return []
    return [str(item) for item in parsed if str(item)]
