"""One summary of arming, policy, lockdown, integrity, and the last self-check.

Printing this does not run an action.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from wraith.actions.arming import read_state
from wraith.actions.policy import default_rules
from wraith.core.permissions import missing_permissions
from wraith.core.registry import get_module


def build_overview(core) -> dict:
    """The same facts the Defense tab and `wraith defense overview` show."""
    from wraith.actions.lockdown import status_report
    from wraith.checks import CHECKS

    state = read_state(core.conn)
    checks = []
    for name in CHECKS():
        module = get_module(name)
        missing = missing_permissions(module.required_permissions, core.config.granted(name))
        checks.append({"name": name, "granted": not missing, "missing": list(missing)})
    rules = tuple(core.config.defense_rules) or default_rules()
    policy = []
    for rule in rules:
        suggestion = rule.get("auto") is False
        policy.append(
            {
                "name": rule["name"],
                "action": rule["action"],
                "suggestion_only": suggestion,
            }
        )
    lockdown = status_report(core.conn)
    integrity = _integrity(core)
    selfcheck = _selfcheck_time(core.home)
    text = _format(state, checks, policy, lockdown, integrity, selfcheck)
    return {
        "state": state["state"],
        "label": state["label"],
        "checks": checks,
        "policy": policy,
        "lockdown": lockdown,
        "integrity": integrity,
        "selfcheck_time": selfcheck,
        "text": text,
    }


def recommended_text() -> str:
    """Grant lines and the first-week sequence. Nothing here is executed."""
    from wraith.checks import CHECKS
    from wraith.modules import load_builtin

    load_builtin()
    lines = [
        "Recommended grants. These commands are not run.",
        "",
    ]
    lines.append("wraith module grant self_check self:read")
    for name in CHECKS():
        module = get_module(name)
        for permission in sorted(module.required_permissions):
            lines.append(f"wraith module grant {name} {permission}")
    for permission in (
        "action:holdfile",
        "action:firewallrule",
        "action:closeprogram",
        "action:offline",
    ):
        lines.append(f"wraith module grant actions {permission}")
    lines.extend(
        [
            "",
            "First week",
            "1. Grant the checks above. Leave the action grants until a dry-run looks right.",
            "2. Run: wraith defense dryrun",
            "3. Let the monitor run. Tune processes.allow and connections.allow in config.json.",
            "4. Arm for a short time: wraith defense arm --for 2h",
            "A decoy lockdown also needs the offline grant, "
            "wraith respond auto enable offline --i-understand, and an administrator.",
            "Automatic close never forces a program. "
            "Automatic firewall rules skip private addresses and the gateway.",
            "",
        ]
    )
    return "\n".join(lines)


def _integrity(core) -> dict:
    present = (core.home / "integrity-manifest.json").is_file()
    try:
        row = core.conn.execute(
            """
            SELECT status, finished_at FROM module_runs
            WHERE module_name = 'integrity' AND finished_at IS NOT NULL
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()
    except Exception:
        row = None
    if row is None:
        last = "not checked yet"
    else:
        last = f"{row['status']} at {row['finished_at']}"
    return {
        "manifest": "present" if present else "missing",
        "last": last,
    }


def _selfcheck_time(home: Path) -> str:
    path = home / "selfcheck-report.txt"
    if not path.is_file():
        return "none"
    try:
        stamp = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
    except OSError:
        return "none"
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def _format(state, checks, policy, lockdown, integrity, selfcheck) -> str:
    lines = [
        f"defense: {state['label']}",
        "checks:",
    ]
    for check in checks:
        if check["granted"]:
            lines.append(f"  {check['name']}: granted")
        else:
            missing = ", ".join(check["missing"])
            lines.append(f"  {check['name']}: not granted ({missing})")
    lines.append("policy:")
    for rule in policy:
        if rule["suggestion_only"]:
            mode = "suggestion only"
        else:
            mode = "can auto-run"
        extra = ""
        if rule["action"] == "lockdown" and not rule["suggestion_only"]:
            extra = " (needs the offline grant, its automatic setting, and --i-understand)"
        lines.append(f"  {rule['name']}: {mode} {rule['action']}{extra}")
    if lockdown.get("active"):
        lines.append(f"lockdown: active since {lockdown.get('started', '')}")
    else:
        lines.append("lockdown: inactive")
    lines.append(f"integrity: manifest {integrity['manifest']}; {integrity['last']}")
    lines.append(f"self-check: {selfcheck}")
    return "\n".join(lines) + "\n"
