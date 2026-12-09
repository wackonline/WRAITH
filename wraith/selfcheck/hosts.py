"""Hosts the owner registers for a port check. Public addresses are refused."""

from __future__ import annotations

import ipaddress

from wraith.errors import WraithError
from wraith.monitor.connections import is_private_lan
from wraith.redact import looks_like_secret

MAX_HOSTS = 32


def normalize_ip(text: str) -> str:
    raw = str(text).strip()
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError as exc:
        raise WraithError(
            f"{raw or 'that value'} is not an IP address. "
            "Host names are not accepted. Nothing was saved."
        ) from exc


def registrable(text: str) -> str:
    """Loopback and private LAN only. Anything else is refused."""
    ip = normalize_ip(text)
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback or is_private_lan(ip):
        return ip
    raise WraithError(
        f"{ip} is a public address. Only loopback and private LAN addresses "
        "(10/8, 172.16/12, 192.168/16, fc00::/7) can be registered. Nothing was saved."
    )


def clean_label(text: str) -> str:
    label = str(text).strip()
    if not label or len(label) > 40 or any(ord(ch) < 32 for ch in label):
        raise WraithError("the label must be 1..40 characters on one line. Nothing was saved.")
    if looks_like_secret(label):
        raise WraithError("that label looks like a secret and was refused. Nothing was saved.")
    return label


def target_for_scan(text: str, registered: tuple[tuple[str, str], ...]) -> tuple[str, str]:
    """Return (ip, label). Loopback is always allowed. Other addresses must be registered."""
    raw = str(text).strip() or "127.0.0.1"
    try:
        ip = str(ipaddress.ip_address(raw))
    except ValueError as exc:
        raise WraithError(
            f"{raw} is not an IP address. Use 127.0.0.1 or a registered private address. "
            "Nothing was scanned."
        ) from exc
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return ip, "loopback"
    if not is_private_lan(ip):
        raise WraithError(
            f"{ip} is a public address. Port checks stay on this computer and registered "
            "private hosts. Nothing was scanned."
        )
    for known, label in registered:
        if known == ip:
            return ip, label
    raise WraithError(
        f"{ip} is not registered. Add it with: wraith selfcheck hosts add {ip} --label NAME. "
        "Nothing was scanned."
    )
