"""Block one remote address or one program with a WRAITH firewall rule.

Windows Defender is not changed. Only rules whose names start with WRAITH-
are listed or removed.
"""

from __future__ import annotations

import ipaddress
import re
import secrets

from wraith.actions.command import run_argv
from wraith.actions.refuse import ActionRefused
from wraith.timeutil import utc_now

_NAME = re.compile(r"^WRAITH-[A-Za-z0-9]{8}$")
_GATEWAY_LINE = re.compile(
    r"(?i)default gateway[^0-9a-f:]*([0-9a-f:.]+)"
)


def rule_name() -> str:
    return "WRAITH-" + secrets.token_hex(4)


def is_wraith_rule(name: str) -> bool:
    return _NAME.fullmatch(name) is not None


def add_rule_argv(
    name: str, *, remote_ip: str = "", program: str = "", direction: str = "out"
) -> list[str]:
    if not is_wraith_rule(name):
        raise ActionRefused(
            "that rule name is not a WRAITH rule. Nothing was changed.",
            result="rule_name",
        )
    argv = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={name}",
        f"dir={'in' if direction == 'in' else 'out'}",
        "action=block",
        "enable=yes",
    ]
    if remote_ip:
        argv.insert(-1, f"remoteip={remote_ip}")
    elif program:
        argv.insert(-1, f"program={program}")
    return argv


def delete_rule_argv(name: str) -> list[str]:
    if not is_wraith_rule(name):
        raise ActionRefused(
            "WRAITH only removes its own rules. Nothing was changed.",
            result="rule_name",
        )
    return [
        "netsh",
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        f"name={name}",
    ]


def wraith_rule_names(text: str) -> list[str]:
    """Rule names from ``netsh ... show rule`` output that belong to WRAITH."""
    found: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line.lower().startswith("rule name:"):
            continue
        name = line.split(":", 1)[1].strip()
        if name.startswith("WRAITH-"):
            found.append(name)
    return found


def parse_default_gateway(text: str) -> str:
    match = _GATEWAY_LINE.search(text)
    if match:
        return match.group(1).strip()
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            return parts[2]
    return ""


def check_address(
    value: str, *, gateway: str = "", force: bool = False, networks: bool = False
) -> str:
    """Return a normalized address, or refuse loopback, unspecified, broadcast, or the gateway."""
    text = value.strip()
    if networks and "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ActionRefused(
                "that is not an IP address. Nothing was changed.",
                result="address",
            ) from exc
        if network.is_loopback or network.is_unspecified:
            raise ActionRefused(
                "that address is not a remote address. Nothing was changed.",
                result="address",
            )
        return str(network)
    try:
        ip = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ActionRefused(
            "that is not an IP address. Nothing was changed.",
            result="address",
        ) from exc
    if ip.is_loopback:
        raise ActionRefused(
            "that address is loopback. Nothing was changed.",
            result="address",
        )
    if ip.is_unspecified:
        raise ActionRefused(
            "that address is unspecified. Nothing was changed.",
            result="address",
        )
    if isinstance(ip, ipaddress.IPv4Address) and int(ip) & 0xFF == 0xFF:
        raise ActionRefused(
            "that address is a broadcast address. Nothing was changed.",
            result="address",
        )
    if gateway:
        try:
            gate = ipaddress.ip_address(gateway.strip())
        except ValueError:
            gate = None
        if gate is not None and ip == gate and not force:
            raise ActionRefused(
                "that address is the default gateway. "
                "Confirm it again with --force to block it. Nothing was changed.",
                result="gateway",
            )
    return str(ip)


def check_program(path: str) -> str:
    text = path.strip()
    if not text or len(text) > 260:
        raise ActionRefused(
            "that program path cannot be used. Nothing was changed.",
            result="program",
        )
    if any(ord(ch) < 32 for ch in text) or any(ch in text for ch in "\"|&"):
        raise ActionRefused(
            "that program path cannot be used. Nothing was changed.",
            result="program",
        )
    return text


def block_target(
    *,
    remote_ip: str = "",
    program: str = "",
    gateway: str = "",
    force: bool = False,
    direction: str = "out",
    networks: bool = False,
    runner=None,
) -> dict:
    """Add one outbound block rule. Returns the undo record."""
    if runner is None:
        runner = run_argv
    if bool(remote_ip) == bool(program):
        raise ActionRefused(
            "Choose one remote address or one program. Nothing was changed.",
            result="target",
        )
    address = ""
    program_path = ""
    if remote_ip:
        address = check_address(remote_ip, gateway=gateway, force=force, networks=networks)
    else:
        program_path = check_program(program)
    name = rule_name()
    argv = add_rule_argv(
        name, remote_ip=address, program=program_path, direction=direction
    )
    code, _out, _err = runner(argv)
    if code != 0:
        from wraith.errors import WraithError

        raise WraithError("Windows Firewall did not add the rule. Nothing was changed.")
    record = {
        "kind": "firewallrule",
        "name": name,
        "remote_ip": address,
        "program": program_path,
        "direction": "in" if direction == "in" else "out",
        "held_at": utc_now(),
    }
    if address:
        summary = f"Blocked {address} with {name}."
    else:
        summary = f"Blocked {program_path} with {name}."
    return {"summary": summary, "record": record, "still_running": False}


def remove_rule(record: dict[str, str], *, runner=None) -> str:
    if runner is None:
        runner = run_argv
    name = str(record.get("name", ""))
    argv = delete_rule_argv(name)
    code, _out, _err = runner(argv)
    if code != 0:
        from wraith.errors import WraithError

        raise WraithError("Windows Firewall did not delete the rule. Nothing was changed.")
    return name
