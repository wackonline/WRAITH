"""Turn off the adapters that are up, and turn exactly those back on."""

from __future__ import annotations

from wraith.actions.command import run_argv
from wraith.actions.refuse import ActionRefused
from wraith.errors import WraithError
from wraith.timeutil import utc_now

SHOW_ARGV = ["netsh", "interface", "show", "interface"]


def set_interface_argv(name: str, *, enabled: bool) -> list[str]:
    _check_name(name)
    state = "enabled" if enabled else "disabled"
    return [
        "netsh",
        "interface",
        "set",
        "interface",
        f"name={name}",
        f"admin={state}",
    ]


def parse_interfaces(text: str) -> list[tuple[str, str]]:
    """Return ``(state, name)`` rows from ``netsh interface show interface``."""
    lines = text.splitlines()
    header_index = None
    for index, line in enumerate(lines):
        if "Interface Name" in line and "Admin State" in line:
            header_index = index
            break
    if header_index is None:
        raise WraithError("adapter list could not be read. Nothing was changed.")
    header = lines[header_index]
    name_at = header.index("Interface Name")
    state_at = header.index("State", header.index("Admin State") + len("Admin State"))
    found: list[tuple[str, str]] = []
    for line in lines[header_index + 1 :]:
        stripped = line.strip()
        if not stripped or set(stripped) <= {"-"}:
            continue
        if len(line) < name_at:
            continue
        name = line[name_at:].strip()
        state_field = line[state_at:name_at].strip()
        state = state_field.split()[0] if state_field else ""
        if name and state:
            found.append((state, name))
    return found


def connected_names(text: str) -> list[str]:
    return [name for state, name in parse_interfaces(text) if state.casefold() == "connected"]


def go_offline(*, runner=None) -> dict[str, object]:
    """Disable every connected adapter. The record lists only the ones that changed."""
    if runner is None:
        runner = run_argv
    code, out, _err = runner(list(SHOW_ARGV))
    if code != 0:
        raise WraithError("adapter list could not be read. Nothing was changed.")
    names = connected_names(out)
    if not names:
        raise ActionRefused("no adapters are up. Nothing was changed.", result="adapters")
    changed: list[str] = []
    for name in names:
        argv = set_interface_argv(name, enabled=False)
        status, _out, _err = runner(argv)
        if status != 0:
            break
        changed.append(name)
    if not changed:
        raise WraithError("no adapter was turned off. Nothing was changed.")
    record = {
        "kind": "offline",
        "adapters": changed,
        "held_at": utc_now(),
    }
    summary = "Turned off " + ", ".join(changed) + "."
    return {"summary": summary, "record": record, "still_running": False}


def restore_adapters(record: dict, *, runner=None) -> str:
    if runner is None:
        runner = run_argv
    names = list(record.get("adapters") or [])
    if not names:
        raise WraithError("that offline record has no adapters. Nothing was changed.")
    for name in names:
        argv = set_interface_argv(str(name), enabled=True)
        code, _out, _err = runner(argv)
        if code != 0:
            raise WraithError(
                f"{name} was not turned back on. The other recorded adapters were left as they are."
            )
    return ", ".join(str(name) for name in names)


def _check_name(name: str) -> None:
    if (
        not name
        or len(name) > 128
        or any(ord(ch) < 32 for ch in name)
        or any(ch in name for ch in "\"|&=")
    ):
        raise ActionRefused(
            "that adapter name cannot be used. Nothing was changed.",
            result="adapter",
        )
