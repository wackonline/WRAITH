"""Run one local command without a shell. Callers pass the exact argument list."""

from __future__ import annotations

from wraith.monitor.command import run_capture


def run_argv(argv: list[str]) -> tuple[int, str, str]:
    return run_capture(argv, timeout=20)
