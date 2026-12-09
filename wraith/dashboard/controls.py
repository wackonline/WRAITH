"""Dashboard actions that do not open a network port."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from wraith.dashboard.vaultform import validate_passphrase
from wraith.db.audit import append_event
from wraith.errors import WraithError
from wraith.logging import get_logger
from wraith.monitor.autostart import (
    disable_login_entry,
    enable_login_entry,
    login_command,
)
from wraith.monitor.launch import monitor_argv
from wraith.monitor.process import monitor_is_running


def launch_monitor(home: Path) -> None:
    """Start ``wraith monitor start`` in a separate windowless process."""
    if monitor_is_running(home):
        raise WraithError(
            "monitor is already running. Stop it with: wraith monitor stop"
        )
    command = monitor_argv(home)
    kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = (
            subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS
        )
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen(command, **kwargs)


def apply_vault(core, password: str, confirm: str) -> str:
    creating = core.config.secrets_backend != "file"
    passphrase = validate_passphrase(password, confirm, creating=creating)
    if creating:
        core.init_vault(passphrase)
        return (
            "Vault created. The passphrase was not written to the log or the database."
        )
    core.unlock_vault(passphrase)
    return "Vault unlocked. The passphrase was not saved."


def apply_autostart(core, action: str) -> str:
    if action == "enable":
        command = login_command(core.home)
        enable_login_entry(command)
        append_event(
            core.conn,
            actor="owner",
            action="monitor.autostart.enable",
            target="WRAITH",
            detail='{"result":"enabled"}',
        )
        get_logger().info("monitor autostart enabled")
        return "Login start is on. No console window will open."
    if action == "disable":
        disable_login_entry()
        append_event(
            core.conn,
            actor="owner",
            action="monitor.autostart.disable",
            target="WRAITH",
            detail='{"result":"disabled"}',
        )
        get_logger().info("monitor autostart disabled")
        return "Login start is off."
    raise WraithError("unknown autostart action")
