"""Read this computer's connections. Nothing here adds a firewall rule."""

from __future__ import annotations

import ipaddress
import json
import sys

from wraith.actions.command import run_argv

PS_COMMAND = [
    "powershell.exe",
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    "$procs = Get-CimInstance Win32_Process | "
    "Select-Object ProcessId,ExecutablePath,CreationDate; "
    "$tcp = Get-NetTCPConnection -ErrorAction SilentlyContinue | "
    "Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess; "
    "$udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | "
    "Select-Object LocalAddress,LocalPort,OwningProcess; "
    "@{processes=$procs; tcp=$tcp; udp=$udp} | ConvertTo-Json -Depth 4 -Compress",
]
NETSTAT_COMMAND = ["netstat", "-ano"]


def collect_connections(*, runner=None) -> tuple[list[dict], dict[int, dict]]:
    """One connection read. Other systems return an empty list and do not spawn a command."""
    if runner is None:
        if sys.platform != "win32":
            return [], {}
        runner = run_argv
    code, out, _err = runner(list(PS_COMMAND))
    if code == 0 and out.strip().startswith("{"):
        return parse_powershell(out)
    code, out, _err = runner(list(NETSTAT_COMMAND))
    if code != 0:
        return [], {}
    return parse_netstat(out), {}


def parse_powershell(text: str) -> tuple[list[dict], dict[int, dict]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [], {}
    if not isinstance(data, dict):
        return [], {}
    programs: dict[int, dict] = {}
    for row in _as_list(data.get("processes")):
        pid = _pid(row.get("ProcessId"))
        exe = str(row.get("ExecutablePath") or "").strip()
        created = str(row.get("CreationDate") or "").strip()
        if pid and exe:
            programs[pid] = {"exe": exe, "created": created or "unknown"}
    rows = []
    for row in _as_list(data.get("tcp")):
        parsed = _ps_row(row, "TCP")
        if parsed:
            rows.append(parsed)
    for row in _as_list(data.get("udp")):
        parsed = _ps_row(row, "UDP")
        if parsed:
            rows.append(parsed)
    return rows, programs


def parse_netstat(text: str) -> list[dict]:
    """TCP established, TCP listeners, and UDP listeners. A missing PID is kept as 0."""
    found = []
    for raw in text.splitlines():
        parts = raw.split()
        if not parts or parts[0].upper() not in {"TCP", "UDP"}:
            continue
        proto = parts[0].upper()
        if len(parts) < 4:
            continue
        local = _endpoint(parts[1])
        remote = _endpoint(parts[2])
        if local is None or remote is None:
            continue
        if proto == "UDP":
            pid = _pid(parts[-1]) if parts[-1].isdigit() else 0
            state = "LISTENING"
        else:
            if parts[-1].isdigit() and len(parts) >= 5:
                state = _state(parts[-2])
                pid = int(parts[-1])
            else:
                state = _state(parts[-1])
                pid = 0
            if state not in {"LISTENING", "ESTABLISHED"}:
                continue
        found.append(
            {
                "proto": proto,
                "local_ip": local[0],
                "local_port": local[1],
                "remote_ip": remote[0],
                "remote_port": remote[1],
                "state": state,
                "pid": pid,
            }
        )
    return found


def is_ignored(ip: str) -> bool:
    """Loopback and link-local addresses are not findings."""
    text = ip.split("%", 1)[0].strip()
    if text in {"*", ""}:
        return False
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return True
    return bool(addr.is_loopback or addr.is_link_local)


def is_private_lan(ip: str) -> bool:
    text = ip.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    if addr.version == 4:
        return addr in ipaddress.ip_network("10.0.0.0/8") or addr in ipaddress.ip_network(
            "172.16.0.0/12"
        ) or addr in ipaddress.ip_network("192.168.0.0/16")
    return addr in ipaddress.ip_network("fc00::/7")


def build_report(
    rows: list[dict],
    programs: dict[int, dict],
    *,
    flagged: set[str],
    allow: dict,
    block: tuple[str, ...],
    seen: set[tuple],
    listeners: set[tuple[str, int]],
    baseline_ready: bool,
) -> dict:
    """Findings for this cycle, plus the baseline and snapshot to store."""
    networks = []
    for item in block:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    allow_nets = []
    for item in allow.get("remote", ()):
        try:
            allow_nets.append(ipaddress.ip_network(str(item), strict=False))
        except ValueError:
            continue
    allow_ports = {int(port) for port in allow.get("ports", ())}
    allow_paths = {_norm(str(path)) for path in allow.get("paths", ())}
    findings = []
    new_seen = []
    new_listeners = []
    snapshot = []
    for row in rows:
        if is_ignored(str(row.get("local_ip") or "")) or is_ignored(str(row.get("remote_ip") or "")):
            continue
        program = programs.get(int(row.get("pid") or 0), {})
        exe = str(program.get("exe") or "")
        created = str(program.get("created") or "")
        local_port = int(row.get("local_port") or 0)
        remote_ip = str(row.get("remote_ip") or "")
        remote_port = int(row.get("remote_port") or 0)
        state = str(row.get("state") or "")
        snapshot.append(
            {
                "program": exe or f"pid:{row.get('pid') or 0}",
                "remote": remote_ip if state.upper() == "ESTABLISHED" else "",
                "port": remote_port if state.upper() == "ESTABLISHED" else local_port,
                "state": state,
            }
        )
        if _allowed(exe, remote_ip, local_port, allow_paths, allow_nets, allow_ports):
            continue
        if state.upper() == "LISTENING" or str(row.get("proto") or "").upper() == "UDP":
            if not exe or local_port <= 0:
                continue
            key = (_norm(exe), local_port)
            if not baseline_ready:
                new_listeners.append((exe, local_port))
                continue
            if key in listeners or key in {( _norm(p), port) for p, port in new_listeners}:
                continue
            new_listeners.append((exe, local_port))
            findings.append(_listener_finding(exe, local_port, int(row.get("pid") or 0), created))
            continue
        if state.upper() != "ESTABLISHED" or not remote_ip or remote_port <= 0:
            continue
        rules = []
        if exe and _norm(exe) in flagged:
            rules.append("flagged-program")
        if _in_networks(remote_ip, networks):
            rules.append("blocklist")
        for rule in rules:
            seen_key = (int(row.get("pid") or 0), created, remote_ip, remote_port, rule)
            if seen_key in seen:
                continue
            seen.add(seen_key)
            new_seen.append(seen_key)
            findings.append(
                _flow_finding(
                    rule=rule,
                    exe=exe,
                    pid=int(row.get("pid") or 0),
                    created=created,
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                    local_port=local_port,
                )
            )
    return {
        "findings": findings,
        "seen": new_seen,
        "listeners": new_listeners,
        "snapshot": snapshot,
        "baseline_ready": True,
    }


def evidence_for(found: dict) -> str:
    if found["rule"] == "new-listener":
        return (
            f"rule: new-listener | program: {found['exe']} | path: {found['exe']} | "
            f"local_port: {found['local_port']} | pid: {found['pid']} | created: {found['created']}"
        )
    return (
        f"rule: {found['rule']} | remote: {found['remote_ip']} | "
        f"remote_port: {found['remote_port']} | program: {found['exe']} | "
        f"path: {found['exe']} | pid: {found['pid']} | created: {found['created']} | "
        f"local_port: {found['local_port']}"
    )


def _listener_finding(exe: str, port: int, pid: int, created: str) -> dict:
    name = exe.replace("\\", "/").rsplit("/", 1)[-1] or "program"
    return {
        "rule": "new-listener",
        "severity": "medium",
        "title": f"new listener {name}:{port}"[:160],
        "exe": exe,
        "pid": pid,
        "created": created,
        "local_port": port,
        "remote_ip": "",
        "remote_port": 0,
    }


def _flow_finding(**kwargs) -> dict:
    rule = kwargs["rule"]
    name = str(kwargs["exe"]).replace("\\", "/").rsplit("/", 1)[-1] or "program"
    title = (
        f"flagged program connected: {name}"
        if rule == "flagged-program"
        else f"blocklisted address: {kwargs['remote_ip']}"
    )
    return {
        "rule": rule,
        "severity": "high",
        "title": title[:160],
        **kwargs,
    }


def _allowed(exe, remote, local_port, paths, networks, ports) -> bool:
    if local_port in ports:
        return True
    if exe and _norm(exe) in paths:
        return True
    return bool(remote and _in_networks(remote, networks))


def _in_networks(ip: str, networks) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    return any(addr in network for network in networks)


def _ps_row(row: dict, proto: str) -> dict | None:
    if not isinstance(row, dict):
        return None
    local_ip = str(row.get("LocalAddress") or "").split("%", 1)[0]
    remote_ip = str(row.get("RemoteAddress") or "").split("%", 1)[0]
    try:
        local_port = int(row.get("LocalPort") or 0)
        remote_port = int(row.get("RemotePort") or 0)
    except (TypeError, ValueError):
        return None
    state = _state(str(row.get("State") or ("LISTENING" if proto == "UDP" else "")))
    if proto == "UDP":
        state = "LISTENING"
    pid = _pid(row.get("OwningProcess"))
    if not local_ip or local_port <= 0:
        return None
    return {
        "proto": proto,
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "state": state.upper(),
        "pid": pid,
    }


def _state(value: str) -> str:
    text = value.strip().upper()
    if text in {"LISTEN", "LISTENING"}:
        return "LISTENING"
    return text


def _endpoint(text: str) -> tuple[str, int] | None:
    if text.startswith("["):
        host, sep, port = text[1:].rpartition("]:")
        if sep != "]:":
            return None
        return host.split("%", 1)[0], int(port) if port.isdigit() else 0
    host, sep, port = text.rpartition(":")
    if sep != ":":
        return None
    if host == "*":
        host = "0.0.0.0"
    if not port.isdigit():
        return host, 0
    return host, int(port)


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return value
    return []


def _pid(value) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, int):
        return value if value > 0 else 0
    text = str(value).strip()
    return int(text) if text.isdigit() else 0


def _norm(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").casefold()
