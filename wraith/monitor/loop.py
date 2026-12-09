"""Foreground monitor loop. One process, no service, no extra threads.

The loop reloads config between checks, runs each granted module, then sleeps.
Sleep is broken into 2 second waits so ``wraith monitor stop`` is noticed
within about 2 seconds.
A module that is not granted is skipped and does not write a denial each cycle.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable

from wraith.core.permissions import missing_permissions
from wraith.core.registry import get_module
from wraith.db.audit import append_event
from wraith.errors import WraithError
from wraith.logging import get_logger
from wraith.monitor.process import (
    acquire_pid,
    clear_stop,
    release_pid,
    stop_requested,
)

POLL_SECONDS = 2.0


def stop_running_monitor(core) -> int:
    """Ask the running monitor to exit and record the request."""
    from wraith.monitor.process import request_stop

    pid = request_stop(core.home)
    append_event(
        core.conn,
        actor="owner",
        action="monitor.stop",
        detail=json.dumps({"result": "requested", "pid": pid}, sort_keys=True),
    )
    get_logger().info("monitor stop requested")
    return pid


def _emit(as_json: bool, payload: dict, text: str) -> None:
    if as_json:
        print(json.dumps(payload, sort_keys=True), flush=True)
    else:
        print(text, flush=True)


def _reload(core) -> None:
    from wraith.config import load_config

    try:
        core.config = load_config(core.home / "config.json")
    except WraithError as exc:
        get_logger().warning("config reload skipped: %s", exc)


def _run_check(core, name: str, *, as_json: bool) -> None:
    module = get_module(name)
    missing = missing_permissions(module.required_permissions, core.config.granted(name))
    if missing:
        joined = ", ".join(missing)
        _emit(
            as_json,
            {"event": "skipped", "module": name, "missing": missing},
            f"{name}: skipped, not granted ({joined})",
        )
        get_logger().info("monitor skipped module=%s missing=%s", name, joined)
        return
    try:
        result = core.run_module(name)
    except WraithError as exc:
        _emit(
            as_json,
            {"event": "error", "module": name, "summary": str(exc)},
            f"{name}: {exc}",
        )
        return
    _emit(
        as_json,
        {
            "event": "check",
            "module": name,
            "ok": result.ok,
            "summary": result.summary,
        },
        result.summary,
    )


def _latest_finding_id(core) -> int:
    row = core.conn.execute("SELECT MAX(id) AS id FROM findings").fetchone()
    if row is None or row["id"] is None:
        return 0
    return int(row["id"])


def _respond(core, since_id: int) -> None:
    """Policy check. Disarmed does nothing. Failures here do not stop the monitor."""
    try:
        from wraith.actions.respond import respond_to_new_findings

        respond_to_new_findings(core, since_id=since_id)
    except WraithError as exc:
        get_logger().warning("defense response skipped: %s", exc)


def _wait(seconds: float, home, pause: Callable[[float], None]) -> bool:
    """Return True when a stop file appears while waiting."""
    remaining = seconds
    while remaining > 0:
        if stop_requested(home):
            return True
        chunk = POLL_SECONDS if remaining > POLL_SECONDS else remaining
        pause(chunk)
        remaining -= chunk
    return stop_requested(home)


def serve(
    core,
    *,
    pause: Callable[[float], None] | None = None,
    max_cycles: int | None = None,
    as_json: bool = False,
) -> int:
    """Run checks until the stop file appears, the cycle cap is hit, or Ctrl+C."""
    sleeper = time.sleep if pause is None else pause
    home = core.home
    acquired = False
    try:
        acquire_pid(home)
        acquired = True
        append_event(
            core.conn,
            actor="owner",
            action="monitor.start",
            detail=json.dumps(
                {"result": "started", "interval_seconds": core.config.monitor_interval},
                sort_keys=True,
            ),
        )
        get_logger().info("monitor started")
        _emit(
            as_json,
            {
                "event": "started",
                "interval_seconds": core.config.monitor_interval,
                "pid": os.getpid(),
            },
            (
                "monitor started\n"
                f"interval_seconds: {core.config.monitor_interval}\n"
                "stop with: wraith monitor stop"
            ),
        )
        from wraith.checks import CHECKS

        cycle = 0
        while True:
            if stop_requested(home):
                break
            _reload(core)
            since_id = _latest_finding_id(core)
            for name in CHECKS():
                if stop_requested(home):
                    break
                _run_check(core, name, as_json=as_json)
            if stop_requested(home):
                break
            _respond(core, since_id)
            cycle += 1
            if max_cycles is not None and cycle >= max_cycles:
                break
            if _wait(core.config.monitor_interval, home, sleeper):
                break
        _emit(as_json, {"event": "stopped"}, "monitor stopped")
        get_logger().info("monitor stopped")
        return 0
    except KeyboardInterrupt:
        try:
            append_event(
                core.conn,
                actor="owner",
                action="monitor.stop",
                detail='{"result":"interrupted"}',
            )
        except (WraithError, OSError):
            pass
        _emit(as_json, {"event": "stopped", "result": "interrupted"}, "monitor stopped")
        return 130
    finally:
        if acquired:
            release_pid(home)
            clear_stop(home)
