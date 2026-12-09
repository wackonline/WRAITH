"""Declarative map from a finding to one suggested action. It does not run it."""

from __future__ import annotations

import re

from wraith.actions.registry import evidence_fields, get_action
from wraith.errors import WraithError

_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
_CHANGES = frozenset({"added", "changed", "removed"})
_RULE_KEYS = frozenset(
    {
        "name",
        "source",
        "severity",
        "action",
        "match",
        "change",
        "path_in",
        "then",
        "block",
        "direction",
        "auto",
        "allow_private",
    }
)
_MAX_RULES = 32

DEFAULT_RULES: tuple[dict, ...] = (
    {
        "name": "decoy-lockdown",
        "source": "decoys",
        "severity": "high",
        "match": "decoy",
        "action": "lockdown",
    },
    {
        "name": "startup-temp",
        "source": "startup",
        "severity": "high",
        "change": "added",
        "path_in": ["temp", "tmp", "downloads"],
        "action": "holdfile",
    },
    {
        "name": "process-medium",
        "source": "processes",
        "severity": "medium",
        "match": "rule:",
        "action": "closeprogram",
        "then": "holdfile",
    },
    {
        "name": "process-high",
        "source": "processes",
        "severity": "high",
        "match": "rule:",
        "action": "closeprogram",
        "then": "holdfile",
    },
    {
        "name": "connection-flagged",
        "source": "connections",
        "severity": "high",
        "match": "rule: flagged-program",
        "action": "firewallrule",
        "block": "program",
        "direction": "out",
    },
    {
        "name": "connection-blocklist",
        "source": "connections",
        "severity": "high",
        "match": "rule: blocklist",
        "action": "firewallrule",
        "block": "remote",
        "direction": "out",
    },
    {
        "name": "integrity-suggest",
        "source": "integrity",
        "severity": "high",
        "match": "integrity",
        "action": "lockdown",
        "auto": False,
    },
    {
        "name": "connection-listener",
        "source": "connections",
        "severity": "medium",
        "match": "rule: new-listener",
        "action": "firewallrule",
        "block": "program",
        "direction": "in",
        "auto": False,
    },
)


def validate_policy(rules: object) -> tuple[dict, ...]:
    """Return cleaned rules. Unknown actions and bad parameters are refused."""
    if not isinstance(rules, list):
        raise WraithError("config.defense.rules must be a list")
    if len(rules) > _MAX_RULES:
        raise WraithError(f"config.defense.rules has more than {_MAX_RULES} rules")
    cleaned: list[dict] = []
    names: set[str] = set()
    for index, raw in enumerate(rules):
        path = f"config.defense.rules[{index}]"
        if not isinstance(raw, dict):
            raise WraithError(f"{path} must be an object")
        extra = sorted(set(raw) - _RULE_KEYS)
        if extra:
            raise WraithError(
                f"{path} has unknown key(s): {', '.join(extra)}. Nothing was changed."
            )
        name = _text(raw.get("name"), f"{path}.name", 64)
        if name in names:
            raise WraithError(f"{path}.name is duplicated. Nothing was changed.")
        names.add(name)
        source = _text(raw.get("source"), f"{path}.source", 64)
        severity = _text(raw.get("severity"), f"{path}.severity", 16)
        if severity not in _SEVERITIES:
            raise WraithError(f"{path}.severity is not a finding severity")
        action = _text(raw.get("action"), f"{path}.action", 32)
        try:
            get_action(action)
        except WraithError as exc:
            raise WraithError(
                f"{path}.action is not a known action. Nothing was changed."
            ) from exc
        rule: dict = {
            "name": name,
            "source": source,
            "severity": severity,
            "action": action,
        }
        if "match" in raw:
            rule["match"] = _text(raw.get("match"), f"{path}.match", 120)
        if "change" in raw:
            change = _text(raw.get("change"), f"{path}.change", 16)
            if change not in _CHANGES:
                raise WraithError(f"{path}.change must be added, changed, or removed")
            rule["change"] = change
        if "path_in" in raw:
            rule["path_in"] = _folders(raw.get("path_in"), f"{path}.path_in")
        if "then" in raw:
            nxt = _text(raw.get("then"), f"{path}.then", 32)
            try:
                get_action(nxt)
            except WraithError as exc:
                raise WraithError(
                    f"{path}.then is not a known action. Nothing was changed."
                ) from exc
            if nxt == action:
                raise WraithError(f"{path}.then must be a different action")
            rule["then"] = nxt
        if "block" in raw:
            block = _text(raw.get("block"), f"{path}.block", 16)
            if block not in {"program", "remote"}:
                raise WraithError(f"{path}.block must be program or remote")
            rule["block"] = block
        if "direction" in raw:
            direction = _text(raw.get("direction"), f"{path}.direction", 8)
            if direction not in {"in", "out"}:
                raise WraithError(f"{path}.direction must be in or out")
            rule["direction"] = direction
        if "auto" in raw:
            if not isinstance(raw.get("auto"), bool):
                raise WraithError(f"{path}.auto must be true or false")
            rule["auto"] = raw["auto"]
        if "allow_private" in raw:
            if not isinstance(raw.get("allow_private"), bool):
                raise WraithError(f"{path}.allow_private must be true or false")
            rule["allow_private"] = raw["allow_private"]
        if "match" not in rule and "change" not in rule and "path_in" not in rule:
            raise WraithError(f"{path} needs match, change, or path_in")
        cleaned.append(rule)
    return tuple(cleaned)


def default_rules() -> tuple[dict, ...]:
    return validate_policy([dict(rule) for rule in DEFAULT_RULES])


def target_for(rule: dict, evidence: str) -> dict:
    """Parameters for the action, or an empty dict when the finding cannot supply them."""
    action = rule["action"]
    if action == "offline":
        return {"ready": True}
    if action == "lockdown":
        return {"ready": True}
    if action == "holdfile":
        path = _file_path(evidence, tuple(rule.get("path_in") or ()))
        if not path:
            return {"ready": False, "reason": "no usable path"}
        return {"ready": True, "path": path}
    fields = evidence_fields(evidence)
    if action == "firewallrule":
        remote = fields.get("remote") or fields.get("ip") or ""
        program = fields.get("program") or fields.get("exe") or ""
        direction = rule.get("direction") or "out"
        block = rule.get("block") or ""
        if block == "program" or (not block and program and not remote):
            if not program:
                return {"ready": False, "reason": "no program"}
            return {"ready": True, "remote_ip": "", "program": program, "direction": direction}
        if not remote and not program:
            return {"ready": False, "reason": "no address or program"}
        if block == "remote" or remote:
            if not remote:
                return {"ready": False, "reason": "no address"}
            return {"ready": True, "remote_ip": remote, "program": "", "direction": direction}
        return {"ready": True, "remote_ip": "", "program": program, "direction": direction}
    if action == "closeprogram":
        if not (fields.get("pid") and fields.get("exe") and fields.get("created")):
            return {"ready": False, "reason": "no pid, exe, and start time"}
        try:
            pid = int(fields["pid"])
        except ValueError:
            return {"ready": False, "reason": "pid is not a number"}
        return {
            "ready": True,
            "pid": pid,
            "exe": fields["exe"],
            "created": fields["created"],
        }
    return {"ready": False, "reason": "unknown action"}


def matching_rule(rules: tuple[dict, ...], finding: dict) -> dict | None:
    for rule in rules:
        if _matches(rule, finding):
            return rule
    return None


def match_policy(rules: tuple[dict, ...], findings: list[dict]) -> list[dict]:
    """Pair each finding with the first matching rule. This does not run an action."""
    found = []
    for finding in findings:
        rule = matching_rule(rules, finding)
        if rule is None:
            continue
        evidence = str(finding.get("evidence") or "")
        steps = []
        for action in (rule["action"], rule["then"]) if rule.get("then") else (rule["action"],):
            cloned = dict(rule)
            cloned["action"] = action
            steps.append({"action": action, "target": target_for(cloned, evidence)})
        found.append(
            {
                "finding": finding,
                "rule": rule,
                "target": steps[0]["target"],
                "steps": steps,
            }
        )
    return found


def _matches(rule: dict, finding: dict) -> bool:
    if str(finding.get("source") or "") != rule["source"]:
        return False
    if str(finding.get("severity") or "") != rule["severity"]:
        return False
    evidence = str(finding.get("evidence") or "")
    title = str(finding.get("title") or "")
    if "match" in rule:
        haystack = f"{title} {evidence}".casefold()
        if rule["match"].casefold() not in haystack:
            return False
    if "change" in rule and f"change: {rule['change']}" not in evidence:
        return False
    if "path_in" in rule and _file_path(evidence, tuple(rule["path_in"])) is None:
        return False
    return True


def _file_path(evidence: str, folders: tuple[str, ...]) -> str | None:
    fields = evidence_fields(evidence)
    candidates = []
    for key in ("current", "path", "key", "detail"):
        value = fields.get(key, "").strip()
        if value:
            candidates.append(value)
    for candidate in candidates:
        if candidate.startswith("..."):
            continue
        if not _looks_like_file(candidate):
            continue
        if folders and not _in_folders(candidate, folders):
            continue
        return candidate
    return None


def _looks_like_file(text: str) -> bool:
    lowered = text.casefold()
    if lowered.startswith(("reg:", "hkcu", "hklm", "task:", "listen:", "proc:")):
        return False
    return "\\" in text or "/" in text


def _in_folders(path: str, folders: tuple[str, ...]) -> bool:
    parts = {piece.casefold() for piece in re.split(r"[\\/]", path) if piece}
    return any(folder.casefold() in parts for folder in folders)


def _text(value: object, path: str, limit: int) -> str:
    if not isinstance(value, str):
        raise WraithError(f"{path} must be text")
    cleaned = value.strip()
    if not cleaned:
        raise WraithError(f"{path} is empty")
    if len(cleaned) > limit or any(ord(ch) < 32 for ch in cleaned):
        raise WraithError(f"{path} must be a single short line")
    return cleaned


def _folders(value: object, path: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise WraithError(f"{path} must be a list of folder names")
    found = []
    for index, item in enumerate(value):
        found.append(_text(item, f"{path}[{index}]", 64))
    return found
