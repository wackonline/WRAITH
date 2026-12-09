"""Apply the response policy after a monitor cycle. Manual actions do not come here."""

from __future__ import annotations

import json
from pathlib import Path

from wraith.actions.arming import ARMED, DISARMED, DRYRUN, read_state
from wraith.actions.policy import default_rules, match_policy
from wraith.db import immediate
from wraith.db.audit import append_event
from wraith.errors import WraithError
from wraith.timeutil import utc_now


def respond_to_new_findings(
    core, *, since_id: int, admin: bool | None = None, lookup=None, current_user: str = ""
) -> list[dict]:
    """DISARMED does nothing. DRYRUN records. ARMED runs only when every gate allows it."""
    state = read_state(core.conn)
    if state["state"] == DISARMED:
        return []
    rows = core.conn.execute(
        """
        SELECT id, title, severity, evidence, source_module
        FROM findings
        WHERE id > ?
        ORDER BY id
        """,
        (int(since_id),),
    ).fetchall()
    findings = [
        {
            "id": int(row["id"]),
            "title": row["title"],
            "severity": row["severity"],
            "evidence": row["evidence"] or "",
            "source": row["source_module"] or "",
        }
        for row in rows
    ]
    rules = core.config.defense_rules or default_rules()
    decisions = []
    for item in match_policy(tuple(rules), findings):
        rule = item["rule"]
        finding = item["finding"]
        if rule["action"] == "lockdown":
            if rule.get("auto") is False:
                _skipped(core, finding, "lockdown", "suggestion only", "suggest_only")
                decisions.append({"finding_id": finding["id"], "result": "skipped"})
                continue
            decisions.extend(
                _lockdown_decision(
                    core,
                    finding,
                    state["state"],
                    admin=admin,
                    lookup=lookup,
                    current_user=current_user,
                )
            )
            continue
        steps = item.get("steps") or [
            {"action": rule["action"], "target": item["target"]}
        ]
        if state["state"] == DRYRUN:
            for step in steps:
                if rule.get("auto") is False:
                    _skipped(core, finding, step["action"], "suggestion only", "suggest_only")
                    decisions.append({"finding_id": finding["id"], "result": "skipped"})
                    continue
                _dry_run(core, finding, step["action"])
                decisions.append({"finding_id": finding["id"], "result": "dry_run"})
            continue
        if state["state"] != ARMED:
            continue
        first = steps[0]
        blocked = _firewall_skip(rule, first["target"])
        if blocked:
            _skipped(core, finding, first["action"], blocked, "policy")
            decisions.append({"finding_id": finding["id"], "result": "skipped"})
            continue
        if not first["target"].get("ready"):
            reason = str(first["target"].get("reason") or "incomplete target")
            _skipped(core, finding, first["action"], reason, "incomplete")
            decisions.append({"finding_id": finding["id"], "result": "skipped"})
            continue
        result = _run(
            core,
            finding,
            first["action"],
            first["target"],
            admin=admin,
            lookup=lookup,
            current_user=current_user,
        )
        decisions.append(result)
        if len(steps) < 2:
            continue
        second = steps[1]
        if result["result"] != "ran" or "still running" in str(result.get("message") or "").casefold():
            _skipped(core, finding, second["action"], "the first step did not finish", "step")
            decisions.append({"finding_id": finding["id"], "result": "skipped"})
            continue
        if second["action"] == "holdfile" and not _hash_matches(finding, second["target"]):
            _skipped(core, finding, second["action"], "the file hash changed or is unavailable", "hash")
            decisions.append({"finding_id": finding["id"], "result": "skipped"})
            continue
        if not second["target"].get("ready"):
            _skipped(core, finding, second["action"], "incomplete target", "incomplete")
            decisions.append({"finding_id": finding["id"], "result": "skipped"})
            continue
        decisions.append(
            _run(
                core,
                finding,
                second["action"],
                second["target"],
                admin=admin,
                lookup=lookup,
                current_user=current_user,
            )
        )
    return decisions


def _lockdown_decision(
    core,
    finding: dict,
    state: str,
    *,
    admin: bool | None,
    lookup=None,
    current_user: str = "",
) -> list[dict]:
    from wraith.actions.lockdown import automatic_gate, record_dry_plan, start_lockdown

    if state == DRYRUN:
        record_dry_plan(core, finding)
        return [{"finding_id": finding["id"], "result": "dry_run"}]
    if state != ARMED:
        return []
    gate = automatic_gate(core, admin=admin)
    if gate is not None:
        code, reason = gate
        _skipped(core, finding, "lockdown", reason, code)
        if code == "rate_limit":
            append_event(
                core.conn,
                actor="owner",
                action="action.refused",
                target="lockdown",
                detail=json.dumps(
                    {
                        "action": "lockdown",
                        "finding_id": finding["id"],
                        "result": "rate_limit",
                    },
                    sort_keys=True,
                ),
            )
        return [{"finding_id": finding["id"], "result": "skipped", "reason": reason}]
    report = start_lockdown(
        core,
        admin=admin,
        automatic=True,
        finding_id=int(finding["id"]),
        lookup=lookup,
        current_user=current_user,
        reason="policy",
    )
    return [
        {
            "finding_id": finding["id"],
            "result": "ran" if report["ok"] else "failed",
            "message": report["message"],
        }
    ]


def _firewall_skip(rule: dict, target: dict) -> str:
    if rule.get("auto") is False:
        return "suggestion only"
    remote = str(target.get("remote_ip") or "")
    if not remote or rule.get("allow_private"):
        return ""
    from wraith.monitor.connections import is_private_lan

    if is_private_lan(remote):
        return "private network"
    return ""


def _hash_matches(finding: dict, target: dict) -> bool:
    from wraith.actions.registry import evidence_fields
    from wraith.monitor.processes import MAX_HASH_BYTES, file_fingerprint

    expected = evidence_fields(str(finding.get("evidence") or "")).get("sha256", "")
    path = str(target.get("path") or "")
    if not expected or expected == "skipped" or not path:
        return False
    info = file_fingerprint(path)
    if not info.get("readable") or int(info.get("size") or 0) > MAX_HASH_BYTES:
        return False
    return str(info.get("sha256") or "") == expected


def _dry_run(core, finding: dict, action: str) -> None:
    summary = f"would have run {action} on finding {finding['id']}"
    _insert(core, action, finding["id"], "dry_run", summary, {"dry_run": True})
    append_event(
        core.conn,
        actor="owner",
        action="defense.dryrun",
        target=action,
        detail=json.dumps(
            {
                "action": action,
                "finding_id": finding["id"],
                "result": "would_run",
            },
            sort_keys=True,
        ),
    )


def _skipped(core, finding: dict, action: str, reason: str, result: str) -> None:
    summary = f"skipped {action} on finding {finding['id']}: {reason}"
    _insert(core, action, finding["id"], "skipped", summary[:400], {"skipped": True})
    append_event(
        core.conn,
        actor="owner",
        action="defense.skipped",
        target=action,
        detail=json.dumps(
            {
                "action": action,
                "finding_id": finding["id"],
                "result": result,
                "reason": reason[:300],
            },
            sort_keys=True,
        ),
    )


def _run(
    core,
    finding: dict,
    action: str,
    target: dict,
    *,
    admin: bool | None,
    lookup=None,
    current_user: str = "",
) -> dict:
    from wraith.actions.runner import perform

    try:
        message = perform(
            core,
            action,
            finding_id=int(finding["id"]),
            path=Path(target["path"]) if target.get("path") else None,
            remote_ip=str(target.get("remote_ip") or ""),
            program=str(target.get("program") or ""),
            pid=target.get("pid"),
            exe=str(target.get("exe") or ""),
            created=str(target.get("created") or ""),
            direction=str(target.get("direction") or "out"),
            admin=admin,
            automatic=True,
            lookup=lookup,
            force=False,
            current_user=current_user,
        )
    except WraithError as exc:
        _insert(
            core,
            action,
            finding["id"],
            "skipped",
            f"skipped {action} on finding {finding['id']}: {exc}"[:400],
            {"skipped": True},
        )
        return {"finding_id": finding["id"], "result": "skipped", "reason": str(exc)}
    return {"finding_id": finding["id"], "result": "ran", "message": message}


def _insert(core, action: str, finding_id: int, status: str, summary: str, payload: dict) -> None:
    with immediate(core.conn):
        core.conn.execute(
            """
            INSERT INTO action_runs (
                action_name, finding_id, status, summary, undo_token,
                undo_json, created_at
            ) VALUES (?, ?, ?, ?, '', ?, ?)
            """,
            (
                action,
                int(finding_id),
                status,
                summary,
                json.dumps(payload, sort_keys=True),
                utc_now(),
            ),
        )
