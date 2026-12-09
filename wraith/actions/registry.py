"""Action descriptions. do and undo live with each action module."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class ActionSpec:
    name: str
    description: str
    needs_admin: bool
    permission: str
    undoable: bool
    admin_detail: str = ""


def holdfile_spec() -> ActionSpec:
    return ActionSpec(
        name="holdfile",
        description=(
            "Move the file into the WRAITH holding folder and rename it "
            "with a .held suffix. The file is not deleted."
        ),
        needs_admin=False,
        permission="action:holdfile",
        undoable=True,
    )


def firewallrule_spec() -> ActionSpec:
    return ActionSpec(
        name="firewallrule",
        description=(
            "Add a Windows Firewall rule that blocks outbound connections "
            "for one remote address or one program. The rule name starts with "
            "WRAITH-. Windows Defender is not changed."
        ),
        needs_admin=True,
        permission="action:firewallrule",
        undoable=True,
    )


def closeprogram_spec() -> ActionSpec:
    return ActionSpec(
        name="closeprogram",
        description=(
            "Ask this program to close with taskkill, without forcing it. "
            "A forced close is a second confirmation."
        ),
        needs_admin=False,
        permission="action:closeprogram",
        undoable=False,
        admin_detail=(
            "This needs an administrator only when the program is elevated "
            "or running as another user. Otherwise it does not."
        ),
    )


def lockdown_spec() -> ActionSpec:
    return ActionSpec(
        name="lockdown",
        description=(
            "Close flagged programs, block them and the blocklisted addresses, "
            "then turn the network off. Restore turns the same adapters back "
            "on and removes only this lockdown's firewall rules."
        ),
        needs_admin=True,
        permission="action:offline",
        undoable=True,
        admin_detail=(
            "Lockdown needs an administrator. Closed programs are not restarted."
        ),
    )


def offline_spec() -> ActionSpec:
    return ActionSpec(
        name="offline",
        description=(
            "Turn off the network adapters that are currently up. "
            "Go back online turns exactly those adapters back on."
        ),
        needs_admin=True,
        permission="action:offline",
        undoable=True,
    )


def get_action(name: str) -> ActionSpec:
    specs = {
        "holdfile": holdfile_spec,
        "firewallrule": firewallrule_spec,
        "closeprogram": closeprogram_spec,
        "offline": offline_spec,
        "lockdown": lockdown_spec,
    }
    if name not in specs:
        from wraith.errors import WraithError

        raise WraithError(f"unknown action {name!r}. Nothing was changed.")
    return specs[name]()


def confirm_text(spec: ActionSpec, subject: str, *, label: str = "Path") -> str:
    """Plain description shown before the owner confirms."""
    if spec.undoable:
        undo = "This can be undone from the Actions list."
    else:
        undo = "This cannot be undone."
    if spec.admin_detail:
        admin = spec.admin_detail
    elif spec.needs_admin:
        admin = "This needs an administrator."
    else:
        admin = "This does not need an administrator."
    return f"{spec.description} {label}: {subject}. {undo} {admin}"


def path_from_evidence(evidence: str) -> str | None:
    """Pull a file path out of a finding. A truncated key is not a path."""
    if not evidence:
        return None
    for part in evidence.split(" | "):
        text = part.strip()
        if text.startswith("path: "):
            value = text[6:].strip()
            return value or None
        if text.startswith("key: "):
            value = text[5:].strip()
            if not value or value.startswith("..."):
                return None
            return value
    return None


def evidence_fields(evidence: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for part in evidence.split(" | "):
        text = part.strip()
        if ": " not in text:
            continue
        key, value = text.split(": ", 1)
        found[key.strip()] = value.strip()
    return found


def suggested_action_names(evidence: str, source: str) -> list[str]:
    names: list[str] = []
    if source in {"files", "decoys", "processes"} and path_from_evidence(evidence) is not None:
        names.append("holdfile")
    fields = evidence_fields(evidence)
    if fields.get("remote") or fields.get("ip") or fields.get("program"):
        names.append("firewallrule")
    if fields.get("pid") and fields.get("exe") and fields.get("created"):
        names.append("closeprogram")
    return names
