"""Plain TCP connect check. No data is sent and no service is probed.

Targets are this computer's loopback address or a private host the owner registered.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from wraith.errors import WraithError

MAX_PORTS = 1024
MAX_CONCURRENCY = 32
DEFAULT_TIMEOUT = 0.4
COMMON_PORTS = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    135,
    139,
    143,
    443,
    445,
    3389,
    5900,
    8080,
)
RISKY = {
    21: "FTP can send a password without encryption. Turn it off if you do not need it.",
    23: "Telnet sends a password without encryption. Turn it off.",
    445: "SMB file sharing is reachable. Turn sharing off if this computer should not share files.",
    3389: "Remote Desktop is reachable. Turn it off, or require Network Level Authentication.",
    5900: "VNC is reachable. Turn it off if you do not need it.",
}


def parse_ports(text: str) -> tuple[int, ...]:
    raw = text.strip()
    if not raw:
        return COMMON_PORTS
    found: list[int] = []
    for part in raw.split(","):
        item = part.strip()
        if not item.isdigit():
            raise WraithError(f"{item or 'a blank entry'} is not a port number. Nothing was scanned.")
        number = int(item)
        if not 1 <= number <= 65535:
            raise WraithError(f"{number} is not a port from 1 to 65535. Nothing was scanned.")
        if number not in found:
            found.append(number)
    if len(found) > MAX_PORTS:
        raise WraithError("at most 1024 ports can be checked. Nothing was scanned.")
    return tuple(found)


def connect_tcp(host: str, port: int, timeout: float) -> bool:
    """Open a TCP connection and close it. Nothing is sent."""
    try:
        sock = socket.create_connection((host, int(port)), float(timeout))
    except OSError:
        return False
    sock.close()
    return True


def scan_ports(
    host: str,
    ports: tuple[int, ...] | list[int],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    concurrency: int = MAX_CONCURRENCY,
    connector=None,
) -> dict:
    selected = tuple(dict.fromkeys(int(port) for port in ports))
    if not selected:
        raise WraithError("name at least one port. Nothing was scanned.")
    if len(selected) > MAX_PORTS:
        raise WraithError("at most 1024 ports can be checked. Nothing was scanned.")
    if concurrency < 1 or concurrency > MAX_CONCURRENCY:
        raise WraithError("at most 32 connections at a time. Nothing was scanned.")
    if timeout < 0.05 or timeout > 3:
        raise WraithError("timeout must be from 0.05 to 3 seconds. Nothing was scanned.")
    opener = connector or connect_tcp
    open_ports: list[dict] = []

    def one(port: int) -> tuple[int, bool]:
        return port, bool(opener(host, port, timeout))

    workers = min(concurrency, len(selected))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for port, is_open in pool.map(one, selected):
            if not is_open:
                continue
            open_ports.append({"port": port, "warning": RISKY.get(port, "")})
    open_ports.sort(key=lambda item: item["port"])
    return {"target": host, "checked": len(selected), "open": open_ports}


def format_ports(result: dict) -> str:
    lines = [f"Ports on {result['target']}", f"Checked {result['checked']} ports.", ""]
    if not result["open"]:
        lines.append("No selected ports accepted a connection.")
        return "\n".join(lines) + "\n"
    for item in result["open"]:
        lines.append(f"open {item['port']}")
        if item["warning"]:
            lines.append(f"  {item['warning']}")
    return "\n".join(lines) + "\n"
