"""Compare two fingerprints and turn the difference into findings.

Findings are single-line text. Evidence is a fingerprint and a redacted
label. File contents and raw registry values are not copied into the database
when they look like a secret.
"""

from __future__ import annotations

from dataclasses import dataclass

from wraith.modules.base import ModuleContext, ModuleResult
from wraith.monitor.snapshot import Snapshot
from wraith.redact import looks_like_secret, redact

FINDING_LIMIT = 200


@dataclass(frozen=True)
class Change:
    kind: str
    key: str
    old: str
    new: str


def should_retain(key: str, rules: tuple[str, ...]) -> bool:
    """A retain rule is '=exact' or '^prefix'. Prefixes must include a boundary."""
    for rule in rules:
        if rule.startswith("=") and key == rule[1:]:
            return True
        if rule.startswith("^") and key.startswith(rule[1:]):
            return True
    return False


def merge_retained(
    previous: dict[str, str], current: dict[str, str], rules: tuple[str, ...]
) -> dict[str, str]:
    """Keep prior fingerprints for sources that could not be read this time."""
    merged = dict(current)
    if not rules:
        return merged
    for key, value in previous.items():
        if key not in merged and should_retain(key, rules):
            merged[key] = value
    return merged


def diff_maps(previous: dict[str, str], current: dict[str, str]) -> list[Change]:
    changes: list[Change] = []
    for key in sorted(set(previous) | set(current)):
        if key not in previous:
            changes.append(Change("added", key, "", current[key]))
        elif key not in current:
            changes.append(Change("removed", key, previous[key], ""))
        elif previous[key] != current[key]:
            changes.append(Change("changed", key, previous[key], current[key]))
    return changes


def display_key(key: str) -> str:
    text = key
    for prefix in ("file:", "folder:", "reg:", "task:", "listen:", "proc:", "session:", "av:"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
            break
    text = text.replace("\r", " ").replace("\n", " ")
    text = redact(text)
    if looks_like_secret(text):
        return "[REDACTED]"
    if len(text) > 120:
        return "..." + text[-117:]
    return text


def severity_for(check: str, kind: str, key: str = "", new: str = "") -> str:
    if check == "antivirus" and key == "av:rtp-noted":
        return "high"
    if check == "antivirus" and key == "av:RealTimeProtectionEnabled":
        if new == "false":
            return "high"
        if new == "true":
            return "low"
    if check == "antivirus" and key.startswith("av:") and new == "false":
        return "high"
    if kind == "removed":
        return "low"
    if check == "network" and key.startswith("listen:"):
        return "high"
    if check == "startup":
        return "high"
    return "medium"


def _evidence(change: Change, detail: str) -> str:
    parts = [f"key: {display_key(change.key)}", f"change: {change.kind}"]
    if change.old:
        parts.append(f"previous: {change.old}")
    if change.new:
        parts.append(f"current: {change.new}")
    if detail:
        shown = redact(detail.replace("\r", " ").replace("\n", " "))
        if looks_like_secret(shown):
            shown = "[REDACTED]"
        parts.append(f"detail: {shown[:500]}")
    text = " | ".join(parts)
    if looks_like_secret(text):
        return f"key: {display_key(change.key)} | change: {change.kind} | detail: [REDACTED]"
    return text[:4000]


def _title(check: str, change: Change) -> str:
    if change.key == "av:rtp-noted" or (
        check == "antivirus"
        and change.key == "av:RealTimeProtectionEnabled"
        and change.new == "false"
    ):
        return "real-time protection is off"
    if (
        check == "antivirus"
        and change.key == "av:RealTimeProtectionEnabled"
        and change.new == "true"
    ):
        return "real-time protection is on"
    kind = change.kind
    key = change.key
    if check == "startup":
        prefix = f"startup entry {kind}"
    elif check == "network" and key.startswith("listen:"):
        prefix = f"listener {kind}"
    elif check == "network" and key.startswith("proc:"):
        prefix = "process not seen before" if kind == "added" else f"process {kind}"
    elif check == "logins":
        prefix = f"sign-in {kind}"
    elif check == "antivirus":
        prefix = f"antivirus {kind}"
    else:
        prefix = f"file {kind}"
    title = f"{prefix}: {display_key(key)}"
    if len(title) > 160:
        title = title[:157] + "..."
    return title


def summary_line(
    check: str,
    changes: list[Change],
    errors: int,
    *,
    established_items: int | None = None,
) -> str:
    if established_items is not None:
        if check in {"startup", "network", "logins", "antivirus"}:
            noun = "entry" if established_items == 1 else "entries"
        else:
            noun = "item" if established_items == 1 else "items"
        text = f"{check} baseline established ({established_items} {noun})"
    else:
        added = sum(1 for change in changes if change.kind == "added")
        changed = sum(1 for change in changes if change.kind == "changed")
        removed = sum(1 for change in changes if change.kind == "removed")
        text = f"{check} check: {added} added, {changed} changed, {removed} removed"
    if errors == 1:
        text += " (1 source error)"
    elif errors:
        text += f" ({errors} source errors)"
    return text


def result_data(
    *,
    baseline: str,
    items: int,
    changes: list[Change],
    errors: int,
) -> dict[str, str]:
    return {
        "baseline": baseline,
        "items": str(items),
        "added": str(sum(1 for change in changes if change.kind == "added")),
        "changed": str(sum(1 for change in changes if change.kind == "changed")),
        "removed": str(sum(1 for change in changes if change.kind == "removed")),
        "errors": str(errors),
    }


def record_changes(
    ctx: ModuleContext,
    *,
    check: str,
    source_module: str,
    changes: list[Change],
    details: dict[str, str],
) -> int:
    """Write one verified finding per change, up to FINDING_LIMIT, plus a remainder."""
    recorded = 0
    for change in changes[:FINDING_LIMIT]:
        _record_one(
            ctx,
            title=_title(check, change),
            summary=f"{change.kind}: {display_key(change.key)}",
            severity=severity_for(check, change.kind, change.key, change.new),
            evidence=_evidence(change, details.get(change.key, "")),
            source_module=source_module,
        )
        recorded += 1
    extra = len(changes) - recorded
    if extra > 0:
        _record_one(
            ctx,
            title=f"{check} check: {extra} more changes",
            summary=f"{extra} further changes were counted in the baseline",
            severity=severity_for(check, "changed"),
            evidence=f"change: counted | detail: {extra} changes not listed individually",
            source_module=source_module,
        )
        recorded += 1
    return recorded


def apply_snapshot(
    ctx: ModuleContext, *, check: str, source_module: str, snapshot: Snapshot
) -> ModuleResult:
    """Record a baseline, or findings for added, changed, and removed items."""
    established, previous = ctx.baseline(check)
    if established:
        current = merge_retained(previous, snapshot.items, snapshot.retain)
        changes = diff_maps(previous, current)
        record_changes(
            ctx,
            check=check,
            source_module=source_module,
            changes=changes,
            details=snapshot.details,
        )
        summary = summary_line(check, changes, len(snapshot.errors))
        state = "compared"
    else:
        current = dict(snapshot.items)
        changes = []
        summary = summary_line(
            check, changes, len(snapshot.errors), established_items=len(current)
        )
        state = "established"
    ctx.save_baseline(check, current)
    ctx.log(summary)
    data = result_data(
        baseline=state,
        items=len(current),
        changes=changes,
        errors=len(snapshot.errors),
    )
    if snapshot.errors:
        detail = "; ".join(snapshot.errors).replace("\r", " ").replace("\n", " ")
        data["error_detail"] = redact(detail)[:500]
    return ModuleResult(ok=True, summary=summary, data=data)


def _record_one(ctx: ModuleContext, **kwargs: str) -> None:
    from wraith.errors import WraithError

    try:
        ctx.record_finding(
            title=kwargs["title"],
            summary=kwargs["summary"],
            severity=kwargs["severity"],
            evidence=kwargs["evidence"],
            source_module=kwargs["source_module"],
        )
        return
    except WraithError:
        pass
    ctx.record_finding(
        title=f"{kwargs['source_module']} change",
        summary="change recorded",
        severity=kwargs["severity"],
        evidence="detail withheld",
        source_module=kwargs["source_module"],
    )
