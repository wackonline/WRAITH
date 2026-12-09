"""One combined self-check report. Writing the file does not change the computer's settings."""

from __future__ import annotations

import html
from pathlib import Path

from wraith.selfcheck.hardening import Check, format_checks
from wraith.selfcheck.inventory import format_inventory


def render_text(inventory: dict, checks: list[Check], ports: dict | None = None) -> str:
    parts = [
        "WRAITH self-check",
        "Read-only. Nothing was changed.",
        "",
        format_inventory(inventory).rstrip(),
        "",
        format_checks(checks).rstrip(),
    ]
    if ports is not None:
        from wraith.selfcheck.ports import format_ports

        parts.extend(["", format_ports(ports).rstrip()])
    return "\n".join(parts) + "\n"


def render_html(inventory: dict, checks: list[Check], ports: dict | None = None) -> str:
    body = html.escape(render_text(inventory, checks, ports))
    return (
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
        "<title>WRAITH self-check</title></head>\n"
        f"<body><pre>{body}</pre></body></html>\n"
    )


def write_report(
    home: Path,
    inventory: dict,
    checks: list[Check],
    ports: dict | None = None,
    *,
    html_copy: bool = False,
) -> Path:
    text = render_text(inventory, checks, ports)
    path = home / "selfcheck-report.txt"
    path.write_text(text, encoding="utf-8")
    if html_copy:
        (home / "selfcheck-report.html").write_text(
            render_html(inventory, checks, ports),
            encoding="utf-8",
        )
    return path


def read_report(home: Path) -> str:
    path = home / "selfcheck-report.txt"
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""
