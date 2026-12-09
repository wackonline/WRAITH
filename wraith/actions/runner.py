"""Run and undo a granted action. Writes the audit log and the undo row."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from wraith.actions.admin import admin_required_message, is_user_admin
from wraith.actions.auto import automatic_action_allowed, recent_action_count
from wraith.actions.closeprogram import close_program, default_lookup
from wraith.actions.firewall import block_target, parse_default_gateway, remove_rule
from wraith.actions.holdfile import hold_file, restore_file
from wraith.actions.offline import go_offline, restore_adapters
from wraith.actions.refuse import ActionRefused
from wraith.actions.registry import get_action
from wraith.db import immediate
from wraith.db.audit import append_event
from wraith.db.records import add_finding
from wraith.errors import WraithError
from wraith.timeutil import utc_now

_MODULE = "actions"
_AUTO_FIELD = {
    "holdfile": "action_auto_holdfile",
    "firewallrule": "action_auto_firewallrule",
    "closeprogram": "action_auto_closeprogram",
    "offline": "action_auto_offline",
}


def _audit(conn, action: str, *, finding_id: int | None, detail: dict) -> None:
    body = dict(detail)
    if finding_id is not None:
        body["finding_id"] = int(finding_id)
    append_event(
        conn,
        actor="owner",
        action=action,
        target=str(detail.get("action", "")),
        detail=json.dumps(body, sort_keys=True),
    )


def _granted(core, permission: str) -> bool:
    return permission in core.config.granted(_MODULE)


def _auto_enabled(core, name: str) -> bool:
    field = _AUTO_FIELD.get(name)
    if field is None:
        return False
    return bool(getattr(core.config, field))


def _gateway_text() -> str:
    from wraith.actions.command import run_argv

    code, out, _err = run_argv(["route", "print", "-4"])
    if code != 0:
        return ""
    return parse_default_gateway(out)


def _dispatch(name: str, **kwargs):
    if name == "holdfile":
        record = hold_file(kwargs["path"], holding=kwargs.get("holding"))
        summary = f"held {Path(record['original']).name}"
        return {"summary": summary, "record": record, "still_running": False}
    if name == "firewallrule":
        gateway = kwargs.get("gateway")
        if gateway is None and kwargs.get("remote_ip"):
            gateway = _gateway_text()
        return block_target(
            remote_ip=kwargs.get("remote_ip") or "",
            program=kwargs.get("program") or "",
            gateway=gateway or "",
            force=bool(kwargs.get("force")),
            direction=str(kwargs.get("direction") or "out"),
            networks=bool(kwargs.get("networks")),
        )
    if name == "closeprogram":
        lookup = kwargs.get("lookup") or default_lookup
        return close_program(
            pid=int(kwargs["pid"]),
            exe=str(kwargs.get("exe") or ""),
            created=str(kwargs.get("created") or ""),
            lookup=lookup,
            force=bool(kwargs.get("force")),
            admin=bool(kwargs.get("admin_ok")),
            current_user=str(kwargs.get("current_user") or ""),
            own_pid=kwargs.get("own_pid"),
        )
    if name == "offline":
        return go_offline()
    raise WraithError(f"unknown action {name!r}. Nothing was changed.")


def _undo_record(name: str, record: dict) -> str:
    if name == "holdfile":
        return Path(restore_file(record)).name
    if name == "firewallrule":
        return remove_rule(record)
    if name == "offline":
        return restore_adapters(record)
    raise WraithError("This cannot be undone. Nothing was restored.")


def perform(
    core,
    name: str,
    *,
    finding_id: int | None,
    path: Path | None = None,
    holding: Path | None = None,
    admin: bool | None = None,
    remote_ip: str = "",
    program: str = "",
    direction: str = "out",
    force: bool = False,
    gateway: str | None = None,
    pid: int | None = None,
    exe: str = "",
    created: str = "",
    lookup=None,
    current_user: str = "",
    own_pid: int | None = None,
    automatic: bool = False,
    networks: bool = False,
) -> str:
    """Run one granted action. Refusals are audited and change nothing."""
    spec = get_action(name)
    if not _granted(core, spec.permission):
        _audit(
            core.conn,
            "action.refused",
            finding_id=finding_id,
            detail={"action": name, "result": "not_granted"},
        )
        raise WraithError(
            f"{name} is not granted. "
            f"Grant it with: wraith module grant actions {spec.permission}. "
            "Nothing was changed."
        )
    if automatic:
        enabled = _auto_enabled(core, name)
        recent = recent_action_count(core.conn, name, core.config.action_rate_limit_seconds)
        if not automatic_action_allowed(enabled, recent_runs=recent):
            _audit(
                core.conn,
                "action.refused",
                finding_id=finding_id,
                detail={"action": name, "result": "auto_off" if not enabled else "rate_limit"},
            )
            raise WraithError(
                f"automatic {name} is off or inside the rate limit. Nothing was changed."
            )
    elevated = is_user_admin() if admin is None else admin
    if spec.needs_admin and not elevated:
        _audit(
            core.conn,
            "action.refused",
            finding_id=finding_id,
            detail={"action": name, "result": "needs_admin"},
        )
        raise WraithError(admin_required_message(name))
    try:
        outcome = _dispatch(
            name,
            path=path,
            holding=holding,
            remote_ip=remote_ip,
            program=program,
            direction=direction,
            force=force,
            gateway=gateway,
            pid=pid,
            exe=exe,
            created=created,
            lookup=lookup,
            current_user=current_user,
            own_pid=own_pid,
            admin_ok=elevated,
            networks=networks,
        )
    except ActionRefused as exc:
        _audit(
            core.conn,
            "action.refused",
            finding_id=finding_id,
            detail={"action": name, "result": exc.result},
        )
        raise
    except WraithError:
        _audit(
            core.conn,
            "action.failed",
            finding_id=finding_id,
            detail={"action": name, "result": "failed"},
        )
        raise
    record = dict(outcome["record"])
    if automatic:
        record["automatic"] = True
    token = secrets.token_hex(8)
    summary = str(outcome["summary"])
    with immediate(core.conn):
        core.conn.execute(
            """
            INSERT INTO action_runs (
                action_name, finding_id, status, summary, undo_token,
                undo_json, created_at
            ) VALUES (?, ?, 'done', ?, ?, ?, ?)
            """,
            (
                name,
                finding_id,
                summary,
                token,
                json.dumps(record, sort_keys=True),
                str(record.get("held_at") or utc_now()),
            ),
        )
    _audit(
        core.conn,
        "action.run",
        finding_id=finding_id,
        detail={"action": name, "result": "ok", "undo_token": token},
    )
    if automatic:
        add_finding(
            core.conn,
            title=f"automatic action ran: {name}",
            summary=f"The automatic setting ran {name}.",
            severity="high",
            disposition="verified",
            evidence=f"action: {name} | change: automatic",
            source_module="actions",
            actor="actions",
        )
    if spec.undoable:
        text = summary if summary.endswith(".") else f"{summary}."
        return f"{text} Undo token {token}."
    return summary


def undo(core, run_id: int, *, admin: bool | None = None) -> str:
    row = core.conn.execute(
        """
        SELECT id, action_name, finding_id, status, undo_json
        FROM action_runs WHERE id = ?
        """,
        (int(run_id),),
    ).fetchone()
    if row is None:
        raise WraithError("that action is not in the list. Nothing was restored.")
    if row["status"] != "done":
        raise WraithError("that action cannot be undone. Nothing was restored.")
    spec = get_action(str(row["action_name"]))
    if not spec.undoable:
        raise WraithError("This cannot be undone. Nothing was restored.")
    if not _granted(core, spec.permission):
        _audit(
            core.conn,
            "action.refused",
            finding_id=row["finding_id"],
            detail={"action": spec.name, "result": "not_granted"},
        )
        raise WraithError(f"{spec.name} is not granted. Nothing was restored.")
    elevated = is_user_admin() if admin is None else admin
    if spec.needs_admin and not elevated:
        _audit(
            core.conn,
            "action.refused",
            finding_id=row["finding_id"],
            detail={"action": spec.name, "result": "needs_admin"},
        )
        raise WraithError(admin_required_message(spec.name))
    try:
        record = json.loads(row["undo_json"])
        restored = _undo_record(spec.name, record)
    except ActionRefused as exc:
        _audit(
            core.conn,
            "action.refused",
            finding_id=row["finding_id"],
            detail={"action": spec.name, "result": exc.result},
        )
        raise
    except WraithError:
        _audit(
            core.conn,
            "action.failed",
            finding_id=row["finding_id"],
            detail={"action": spec.name, "result": "undo_failed"},
        )
        raise
    with immediate(core.conn):
        core.conn.execute(
            """
            UPDATE action_runs
            SET status = 'undone', undone_at = ?
            WHERE id = ?
            """,
            (utc_now(), int(run_id)),
        )
    _audit(
        core.conn,
        "action.undo",
        finding_id=row["finding_id"],
        detail={"action": spec.name, "result": "ok", "restored": restored},
    )
    return f"Restored {restored}."


def restore_network(core, *, admin: bool | None = None) -> str:
    """Turn adapters back on. An active lockdown is undone in reverse first."""
    from wraith.actions.lockdown import active_lockdown, restore_lockdown

    messages: list[str] = []
    if active_lockdown(core.conn) is not None:
        messages.append(restore_lockdown(core, admin=admin))
    rows = core.conn.execute(
        """
        SELECT id FROM action_runs
        WHERE action_name = 'offline' AND status = 'done'
        ORDER BY id DESC
        """
    ).fetchall()
    if rows:
        messages.extend(undo(core, int(row["id"]), admin=admin) for row in rows)
    if not messages:
        return "Offline mode is not on. Nothing was changed."
    return " ".join(messages)


def offline_active(conn) -> bool:
    row = conn.execute(
        """
        SELECT id FROM action_runs
        WHERE action_name = 'offline' AND status = 'done'
        LIMIT 1
        """
    ).fetchone()
    return row is not None


def list_runs(conn) -> list[dict]:
    rows = conn.execute(
        """
        SELECT id, action_name, finding_id, status, summary, undo_json, created_at
        FROM action_runs
        ORDER BY id DESC
        LIMIT 40
        """
    ).fetchall()
    found = []
    for row in rows:
        try:
            undoable = get_action(str(row["action_name"])).undoable
        except WraithError:
            undoable = False
        automatic = False
        try:
            payload = json.loads(row["undo_json"] or "{}")
            automatic = bool(isinstance(payload, dict) and payload.get("automatic"))
        except json.JSONDecodeError:
            automatic = False
        found.append(
            {
                "id": int(row["id"]),
                "action_name": row["action_name"],
                "finding_id": row["finding_id"] if row["finding_id"] is not None else "",
                "status": row["status"],
                "summary": row["summary"],
                "created_at": row["created_at"],
                "automatic": automatic,
                "can_undo": row["status"] == "done" and undoable,
            }
        )
    return found
