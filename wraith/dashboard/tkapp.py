"""Native dashboard window. Tk and the standard library only.

This process does not listen on a port. It calls the same Python functions
the page uses. Closing the window does not stop the monitor.
"""

from __future__ import annotations

import threading
from pathlib import Path

from wraith.actions.admin import relaunch_as_admin
from wraith.actions.registry import (
    closeprogram_spec,
    confirm_text,
    evidence_fields,
    firewallrule_spec,
    holdfile_spec,
    offline_spec,
    path_from_evidence,
    suggested_action_names,
)
from wraith.actions.runner import perform, restore_network, undo
from wraith.core.lifecycle import WraithCore
from wraith.dashboard.controls import apply_autostart, apply_vault, launch_monitor
from wraith.dashboard.theme import (
    AMBER,
    BG,
    DIM,
    FAINT,
    RED,
    REFRESH_MS,
    choose_family,
)
from wraith.dashboard.view import collect_view
from wraith.dashboard.window import icon_path, set_app_user_model_id
from wraith.errors import WraithError
from wraith.monitor.autostart import autostart_enabled
from wraith.monitor.loop import stop_running_monitor


class DashboardActions:
    """Work the window asks for. No widget and no passphrase is kept here."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.notice = ""
        self.pending_force = None

    def snapshot(self) -> dict:
        with WraithCore.open(self.home) as core:
            view = collect_view(core)
        view["autostart"] = autostart_enabled()
        view["notice"] = self.notice
        return view

    def start_monitor(self) -> str:
        launch_monitor(self.home)
        self.notice = "Monitor start requested."
        return self.notice

    def stop_monitor(self) -> str:
        with WraithCore.open(self.home) as core:
            stop_running_monitor(core)
        self.notice = "Monitor stop requested."
        return self.notice

    def submit_vault(self, password: str, confirm: str) -> str:
        try:
            with WraithCore.open(self.home) as core:
                message = apply_vault(core, password, confirm)
        except WraithError as exc:
            message = str(exc)
        self.notice = message
        return message

    def set_autostart(self, action: str) -> str:
        try:
            with WraithCore.open(self.home) as core:
                message = apply_autostart(core, action)
        except WraithError as exc:
            message = str(exc)
        self.notice = message
        return message

    def hold_file(self, finding_id: int, path: str) -> str:
        with WraithCore.open(self.home) as core:
            message = perform(
                core, "holdfile", finding_id=finding_id, path=Path(path)
            )
        self.notice = message
        return message

    def block_connection(self, finding_id: int, *, remote_ip: str = "", program: str = "", force: bool = False) -> str:
        with WraithCore.open(self.home) as core:
            message = perform(
                core,
                "firewallrule",
                finding_id=finding_id,
                remote_ip=remote_ip,
                program=program,
                force=force,
            )
        self.notice = message
        return message

    def close_program(self, finding_id: int, pid: int, exe: str, created: str, *, force: bool = False) -> str:
        with WraithCore.open(self.home) as core:
            message = perform(
                core,
                "closeprogram",
                finding_id=finding_id,
                pid=pid,
                exe=exe,
                created=created,
                force=force,
            )
        if "still running" in message.casefold() and not force:
            self.pending_force = {
                "finding_id": finding_id,
                "pid": pid,
                "exe": exe,
                "created": created,
            }
        else:
            self.pending_force = None
        self.notice = message
        return message

    def consume_pending_force(self):
        pending = self.pending_force
        self.pending_force = None
        return pending

    def go_offline(self) -> str:
        with WraithCore.open(self.home) as core:
            message = perform(core, "offline", finding_id=None)
        self.notice = message
        return message

    def defense_dryrun(self) -> str:
        from wraith.actions.arming import set_dryrun

        with WraithCore.open(self.home) as core:
            set_dryrun(core.conn, reason="window")
        self.notice = "Dry run is on. Automatic actions are recorded and not run."
        return self.notice

    def defense_disarm(self) -> str:
        from wraith.actions.arming import disarm

        with WraithCore.open(self.home) as core:
            disarm(core.conn, reason="window")
        self.notice = "Disarmed. Nothing runs automatically."
        return self.notice

    def defense_arm(self, duration: str) -> str:
        from wraith.actions.arming import arm_for, parse_duration

        seconds = parse_duration(duration)
        with WraithCore.open(self.home) as core:
            state = arm_for(core.conn, seconds=seconds, no_expiry=False, reason="window")
        self.notice = state["label"]
        return self.notice

    def run_selfcheck(self) -> str:
        from wraith.selfcheck.hardening import collect_facts, review_all
        from wraith.selfcheck.hosts import target_for_scan
        from wraith.selfcheck.inventory import collect_inventory
        from wraith.selfcheck.ports import parse_ports, scan_ports
        from wraith.selfcheck.report import write_report

        inventory = collect_inventory()
        checks = review_all(collect_facts())
        ip, _label = target_for_scan("127.0.0.1", ())
        scanned = scan_ports(ip, parse_ports(""), timeout=0.2, concurrency=32)
        path = write_report(self.home, inventory, checks, scanned)
        self.notice = f"Self-check report written to {path.name}. Nothing was changed."
        return self.notice

    def lockdown_start(self) -> str:
        from wraith.actions.lockdown import start_lockdown

        with WraithCore.open(self.home) as core:
            report = start_lockdown(core, reason="window")
        self.notice = report["message"]
        return report["message"]

    def lockdown_restore(self) -> str:
        from wraith.actions.lockdown import restore_lockdown

        with WraithCore.open(self.home) as core:
            message = restore_lockdown(core)
        self.notice = message
        return message

    def go_online(self) -> str:
        with WraithCore.open(self.home) as core:
            message = restore_network(core)
        self.notice = message
        return message

    def undo_action(self, run_id: int) -> str:
        with WraithCore.open(self.home) as core:
            message = undo(core, run_id)
        self.notice = message
        return message

    def relaunch_admin(self) -> str:
        message = relaunch_as_admin()
        self.notice = message
        return message

    def close(self) -> None:
        """The window went away. The monitor is another process and stays up."""
        return


def run_tk(home: Path) -> None:
    """Open the Tk window. A missing display raises WraithError and stops nothing."""
    set_app_user_model_id()
    try:
        import tkinter as tk
        from tkinter import ttk
    except ImportError as exc:
        raise WraithError("Tkinter is not available. Nothing was opened.") from exc
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        raise WraithError(
            "No display is available for the Tk window. Nothing was opened."
        ) from exc
    app = _Window(root, home, tk, ttk)
    app.run()


class _Window:
    def __init__(self, root, home: Path, tk, ttk) -> None:
        self.root = root
        self.tk = tk
        self.ttk = ttk
        self.actions = DashboardActions(home)
        self._closed = False
        self._refresh_job = None
        root.title("WRAITH")
        try:
            families = self.tk.font.families(root)
        except Exception:
            families = ()
        self.family = choose_family(families)
        root.option_add("*Background", BG)
        root.option_add("*Foreground", AMBER)
        root.option_add("*Font", self._font(10))
        root.option_add("*selectBackground", FAINT)
        root.option_add("*selectForeground", AMBER)
        root.option_add("*insertBackground", AMBER)
        root.configure(bg=BG)
        root.geometry("960x780")
        icon = icon_path()
        if icon.is_file():
            try:
                root.iconbitmap(default=str(icon))
            except tk.TclError:
                pass
        root.protocol("WM_DELETE_WINDOW", self._close)
        self._build()
        self._refresh()

    def run(self) -> None:
        self.root.mainloop()

    def _close(self) -> None:
        self._closed = True
        self.actions.close()
        if self._refresh_job is not None:
            try:
                self.root.after_cancel(self._refresh_job)
            except self.tk.TclError:
                pass
        self.root.destroy()

    def _build(self) -> None:
        tk = self.tk
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True, padx=16, pady=12)
        tk.Label(
            outer, text="C:\\WRAITH>", bg=BG, fg=AMBER, font=self._font(16, bold=True)
        ).pack(anchor="w")
        self.intro = tk.Label(outer, text="", bg=BG, fg=DIM, justify="left", font=self._font(10))
        self.intro.pack(anchor="w")
        self.defense = tk.Label(
            outer, text="DISARMED", bg=BG, fg=AMBER, font=self._font(14, bold=True)
        )
        self.defense.pack(anchor="w", pady=(8, 0))
        self.notice = tk.Label(
            outer, text="", bg=BG, fg=DIM, justify="left", wraplength=860, font=self._font(10)
        )
        self.notice.pack(anchor="w", pady=(6, 0))

        self.status = tk.Label(outer, text="", bg=BG, fg=AMBER, justify="left", font=self._font(10))
        self.status.pack(anchor="w", pady=(12, 0))
        self.checks = tk.Label(outer, text="", bg=BG, fg=DIM, justify="left", font=self._font(10))
        self.checks.pack(anchor="w")

        buttons = tk.Frame(outer, bg=BG)
        buttons.pack(anchor="w", pady=8)
        self._button(buttons, "Refresh", self._refresh).pack(side="left", padx=(0, 6))
        self._button(buttons, "Start monitor", self._start).pack(side="left", padx=(0, 6))
        self._button(buttons, "Stop monitor", self._stop).pack(side="left", padx=(0, 6))
        self.login_button = self._button(buttons, "Turn on login start", self._login)
        self.login_button.pack(side="left", padx=(0, 6))
        self._button(buttons, "Relaunch as admin", self._relaunch).pack(side="left")
        self.offline_button = self._button(outer, "Go offline", self._offline)
        self.offline_button.pack(anchor="w", pady=(0, 6))
        self.lock_banner = tk.Label(
            outer,
            text="",
            bg=BG,
            fg=RED,
            justify="left",
            wraplength=860,
            font=self._font(14, bold=True),
        )
        notebook = self.ttk.Notebook(outer)
        self.notebook = notebook
        notebook.pack(fill="both", expand=True, pady=(8, 0))
        defense_tab = tk.Frame(notebook, bg=BG)
        findings_tab = tk.Frame(notebook, bg=BG)
        actions_tab = tk.Frame(notebook, bg=BG)
        auto_tab = tk.Frame(notebook, bg=BG)
        connections_tab = tk.Frame(notebook, bg=BG)
        selfcheck_tab = tk.Frame(notebook, bg=BG)
        notebook.add(defense_tab, text="DEFENSE")
        notebook.add(findings_tab, text="FINDINGS")
        notebook.add(connections_tab, text="CONNECTIONS")
        notebook.add(actions_tab, text="ACTIONS")
        notebook.add(auto_tab, text="AUTO LOG")
        notebook.add(selfcheck_tab, text="SELF-CHECK")
        self.defense_summary = tk.Text(
            defense_tab,
            height=8,
            bg=BG,
            fg=AMBER,
            insertbackground=AMBER,
            selectbackground=FAINT,
            selectforeground=AMBER,
            highlightbackground=AMBER,
            highlightcolor=AMBER,
            highlightthickness=1,
            wrap="word",
            relief="flat",
            font=self._font(10),
        )
        self.defense_summary.pack(fill="x", pady=(6, 4))
        self.defense_summary.bind("<Key>", lambda _event: "break")
        self.defense_summary.bind("<<Paste>>", lambda _event: "break")
        defense_buttons = tk.Frame(defense_tab, bg=BG)
        defense_buttons.pack(anchor="w", pady=(0, 6))
        self._button(defense_buttons, "Dry run", self._dryrun).pack(side="left", padx=(0, 6))
        self._button(defense_buttons, "Arm", self._arm).pack(side="left", padx=(0, 6))
        self._button(defense_buttons, "Disarm", self._disarm).pack(side="left")
        self.lock_button = self._button(defense_tab, "Lockdown", self._lockdown)
        self.lock_button.configure(font=self._font(16, bold=True))
        self.lock_button.pack(anchor="w", pady=(0, 6))
        self.restore_button = self._button(defense_tab, "Restore", self._lock_restore)
        self.restore_button.configure(font=self._font(16, bold=True), fg=RED)
        self.defense_log = self._tree(defense_tab, ("when", "action", "status", "summary"))
        self._button(selfcheck_tab, "Run self-check", self._selfcheck).pack(anchor="w", pady=(6, 4))
        self.selfcheck = tk.Text(
            selfcheck_tab,
            height=16,
            bg=BG,
            fg=AMBER,
            insertbackground=AMBER,
            selectbackground=FAINT,
            selectforeground=AMBER,
            highlightbackground=AMBER,
            highlightcolor=AMBER,
            highlightthickness=1,
            wrap="word",
            relief="flat",
            font=self._font(10),
        )
        self.selfcheck.pack(fill="both", expand=True)
        self.selfcheck.bind("<Key>", lambda _event: "break")
        self.selfcheck.bind("<<Paste>>", lambda _event: "break")
        self.connections = self._tree(
            connections_tab, ("program", "remote", "port", "state")
        )
        self.auto_log = self._tree(auto_tab, ("when", "action", "status", "summary"))
        self.findings = self._tree(
            findings_tab, ("when", "severity", "disposition", "title", "source")
        )
        hold_row = tk.Frame(findings_tab, bg=BG)
        hold_row.pack(anchor="w", pady=6)
        self._button(hold_row, "Hold this file", self._hold).pack(side="left", padx=(0, 6))
        self._button(hold_row, "Block connection", self._block).pack(side="left", padx=(0, 6))
        self._button(hold_row, "Block this address", lambda: self._block_kind("address")).pack(
            side="left", padx=(0, 6)
        )
        self._button(hold_row, "Block this program", lambda: self._block_kind("program")).pack(
            side="left", padx=(0, 6)
        )
        self._button(hold_row, "Close program", self._close_program).pack(side="left")
        self.action_runs = self._tree(
            actions_tab, ("when", "action", "status", "summary")
        )
        undo_row = tk.Frame(actions_tab, bg=BG)
        undo_row.pack(anchor="w", pady=6)
        self._button(undo_row, "Undo", self._undo).pack(side="left")
        self._finding_rows = {}
        self._action_rows = {}
        self._heading(outer, "VAULT")
        self.vault_lead = tk.Label(
            outer, text="", bg=BG, fg=DIM, justify="left", wraplength=860, font=self._font(10)
        )
        self.vault_lead.pack(anchor="w")
        form = tk.Frame(outer, bg=BG)
        form.pack(anchor="w", pady=4)
        tk.Label(form, text="PASSPHRASE", bg=BG, fg=AMBER, font=self._font(10)).grid(
            row=0, column=0, sticky="w"
        )
        self.password = tk.Entry(
            form,
            show="*",
            bg=BG,
            fg=AMBER,
            insertbackground=AMBER,
            selectbackground=FAINT,
            selectforeground=AMBER,
            highlightbackground=AMBER,
            highlightcolor=AMBER,
            highlightthickness=1,
            relief="flat",
            font=self._font(10),
            width=40,
        )
        self.password.grid(row=0, column=1, padx=8, pady=2)
        tk.Label(form, text="CONFIRM", bg=BG, fg=AMBER, font=self._font(10)).grid(
            row=1, column=0, sticky="w"
        )
        self.confirm = tk.Entry(
            form,
            show="*",
            bg=BG,
            fg=AMBER,
            insertbackground=AMBER,
            selectbackground=FAINT,
            selectforeground=AMBER,
            highlightbackground=AMBER,
            highlightcolor=AMBER,
            highlightthickness=1,
            relief="flat",
            font=self._font(10),
            width=40,
        )
        self.confirm.grid(row=1, column=1, padx=8, pady=2)
        self._button(form, "Save vault", self._vault).grid(row=2, column=1, sticky="w", pady=4)

        self._heading(outer, "AUDIT LOG")
        self.chain = tk.Label(outer, text="", bg=BG, fg=AMBER, justify="left", font=self._font(10))
        self.chain.pack(anchor="w")
        self.events = self._tree(outer, ("when", "action", "actor", "target", "detail"))

    def _write_mono(self, widget, text: str) -> None:
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.tag_configure("bad", foreground=RED)
        widget.tag_remove("bad", "1.0", "end")
        for index, line in enumerate(str(text).splitlines(), start=1):
            folded = line.casefold()
            if (
                folded.startswith("fail")
                or " fail " in f" {folded} "
                or "lockdown: active" in folded
                or folded.startswith("defense: armed")
                or "not valid" in folded
            ):
                widget.tag_add("bad", f"{index}.0", f"{index}.end")

    def _font(self, size: int, *, bold: bool = False):
        if bold:
            return (self.family, size, "bold")
        return (self.family, size)

    def _mark(self, text: str) -> str:
        return f"[ {text.upper()} ]"

    def _heading(self, parent, text: str):
        shown = text if str(text).startswith("//") else f"// {text.upper()}"
        label = self.tk.Label(
            parent, text=shown, bg=BG, fg=AMBER, font=self._font(13, bold=True)
        )
        label.pack(anchor="w", pady=(14, 2))
        return label

    def _button(self, parent, text: str, command):
        return self.tk.Button(
            parent,
            text=self._mark(text),
            command=command,
            bg=BG,
            fg=AMBER,
            activebackground=BG,
            activeforeground=AMBER,
            highlightbackground=AMBER,
            highlightcolor=AMBER,
            highlightthickness=1,
            disabledforeground=FAINT,
            relief="flat",
            bd=0,
            font=self._font(10),
            padx=8,
            pady=3,
        )

    def _tree(self, parent, columns: tuple[str, ...]):
        frame = self.tk.Frame(parent, bg=BG, highlightbackground=AMBER, highlightthickness=1)
        frame.pack(fill="both", expand=True)
        tree = self.ttk.Treeview(frame, columns=columns, show="headings", height=6)
        for name in columns:
            tree.heading(name, text=name.upper())
            tree.column(name, width=140, anchor="w")
        tree.pack(fill="both", expand=True)
        style = self.ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except self.tk.TclError:
            pass
        mono = self._font(10)
        style.configure(
            "Treeview",
            background=BG,
            fieldbackground=BG,
            foreground=AMBER,
            bordercolor=FAINT,
            lightcolor=BG,
            darkcolor=BG,
            borderwidth=1,
            rowheight=22,
            font=mono,
        )
        style.configure(
            "Treeview.Heading",
            background=BG,
            foreground=AMBER,
            bordercolor=FAINT,
            lightcolor=BG,
            darkcolor=BG,
            relief="flat",
            font=mono,
        )
        style.map(
            "Treeview.Heading",
            background=[("active", BG), ("pressed", FAINT)],
            foreground=[("active", AMBER), ("pressed", AMBER)],
        )
        style.configure(
            "TNotebook",
            background=BG,
            bordercolor=AMBER,
            lightcolor=BG,
            darkcolor=BG,
            borderwidth=1,
        )
        style.configure(
            "TNotebook.Tab",
            background=BG,
            foreground=DIM,
            bordercolor=FAINT,
            lightcolor=BG,
            darkcolor=BG,
            padding=(8, 4),
            font=mono,
        )
        style.map(
            "TNotebook.Tab",
            background=[
                ("selected", BG),
                ("active", BG),
                ("pressed", BG),
                ("focus", BG),
            ],
            foreground=[
                ("selected", AMBER),
                ("active", AMBER),
                ("pressed", AMBER),
                ("focus", AMBER),
            ],
            bordercolor=[("selected", AMBER), ("active", FAINT), ("focus", AMBER)],
        )
        style.map(
            "Treeview",
            background=[("selected", FAINT), ("active", FAINT), ("focus", FAINT)],
            foreground=[("selected", AMBER), ("active", AMBER), ("focus", AMBER)],
        )
        for name in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
            style.configure(
                name,
                background=FAINT,
                troughcolor=BG,
                bordercolor=BG,
                arrowcolor=AMBER,
                lightcolor=BG,
                darkcolor=BG,
            )
            style.map(
                name,
                background=[("active", DIM), ("pressed", DIM), ("!active", FAINT)],
                arrowcolor=[("active", AMBER), ("pressed", AMBER)],
            )
        tree.tag_configure("alert", foreground=RED)
        tree.tag_configure("ok", foreground=AMBER)
        return tree

    def _refresh(self) -> None:
        if self._closed:
            return
        threading.Thread(target=self._load, name="wraith-refresh", daemon=True).start()

    def _load(self) -> None:
        try:
            view = self.actions.snapshot()
            error = ""
        except Exception as exc:
            view = None
            error = str(exc)
        if self._closed:
            return
        try:
            self.root.after(0, lambda: self._show(view, error))
        except self.tk.TclError:
            return

    def _show(self, view: dict | None, error: str) -> None:
        if self._closed:
            return
        if view is None:
            self.notice.configure(text=error)
        else:
            self._fill(view)
        if self._refresh_job is not None:
            try:
                self.root.after_cancel(self._refresh_job)
            except self.tk.TclError:
                pass
        self._refresh_job = self.root.after(REFRESH_MS, self._refresh)

    def _fill(self, view: dict) -> None:
        running = bool(view["monitor_running"])
        self.intro.configure(text=f"// {view['owner']}  {view['home']}")
        self.notice.configure(text=view.get("notice") or "")
        last = view["last_check"] or "no check yet"
        stale = bool(view.get("monitor_stale"))
        health = ""
        if stale:
            health = (
                "\nMonitor has not finished a cycle in 3 intervals. "
                "It starts again at login."
            )
        self.status.configure(
            text=f"// MONITOR: {'RUNNING' if running else 'STOPPED'}\n// LAST CHECK: {last}{health}",
            fg=RED if stale else (AMBER if running else DIM),
        )
        lines = []
        for check in view["checks"]:
            if check["granted"]:
                lines.append(f"{check['name']}: granted")
            else:
                missing = ", ".join(check["missing"])
                lines.append(f"{check['name']}: not granted ({missing})")
        self.checks.configure(text="\n".join(lines))
        self._finding_rows = {f"row-{row['id']}": row for row in view["findings"]}
        self._action_rows = {f"row-{row['id']}": row for row in view["action_runs"]}
        self._replace(self.findings, view["findings"], ("created_at", "severity", "disposition", "title", "source"))
        self._replace(
            self.action_runs,
            view["action_runs"],
            ("created_at", "action_name", "status", "summary"),
        )
        self._replace(
            self.connections,
            view.get("connections", []),
            ("program", "remote", "port", "state"),
        )
        self._replace(
            self.auto_log,
            view.get("auto_log", []),
            ("created_at", "action_name", "status", "summary"),
        )
        self._replace(
            self.defense_log,
            view.get("auto_log", []),
            ("created_at", "action_name", "status", "summary"),
        )
        summary = view.get("overview") or "defense: DISARMED\n"
        self._write_mono(self.defense_summary, summary)
        defense = view.get("defense") or {"state": "disarmed", "label": "DISARMED"}
        colors = {"disarmed": AMBER, "dryrun": AMBER, "armed": RED}
        self.defense.configure(
            text=str(defense.get("label") or "DISARMED"),
            fg=colors.get(str(defense.get("state")), AMBER),
        )
        if view["vault_exists"]:
            lead = "The vault exists. Type the passphrase in both fields to unlock it. It is not saved."
        else:
            lead = "Create the vault. Both fields must match and be at least 12 characters. It is not saved."
        self.vault_lead.configure(text=lead)
        chain = "valid" if view["audit_valid"] else "not valid"
        self.chain.configure(
            text=f"Chain: {chain}. {view['audit_detail']}",
            fg=AMBER if view["audit_valid"] else RED,
        )
        self._replace(
            self.events,
            view["events"],
            ("ts", "action", "actor", "target", "detail"),
        )
        lock = view.get("lockdown") or {"active": False}
        if lock.get("active"):
            self.lock_banner.configure(
                text=(
                    "LOCKDOWN is active since "
                    f"{lock.get('started', '')}. "
                    "Restore turns the same adapters back on and removes only "
                    "this lockdown's firewall rules. Closed programs stay closed."
                )
            )
            self.lock_banner.pack(anchor="w", pady=(0, 6), before=self.notebook)
            self.restore_button.pack(
                anchor="w", pady=(0, 6), before=self.defense_log.master
            )
        else:
            self.lock_banner.pack_forget()
            self.restore_button.pack_forget()
        if view.get("offline_active"):
            self.offline_button.configure(
                text=self._mark("Go back online"),
                command=self._online,
                font=self._font(16, bold=True),
                fg=RED,
            )
        else:
            self.offline_button.configure(
                text=self._mark("Go offline"),
                command=self._offline,
                font=self._font(10),
                fg=AMBER,
            )
        if view.get("autostart"):
            self.login_button.configure(text=self._mark("Turn off login start"))
            self._login_action = "disable"
        else:
            self.login_button.configure(text=self._mark("Turn on login start"))
            self._login_action = "enable"
        report = view.get("selfcheck_report") or "No self-check report yet."
        self._write_mono(self.selfcheck, report)

    def _replace(self, tree, rows: list[dict], keys: tuple[str, ...]) -> None:
        tree.delete(*tree.get_children())
        for row in rows:
            values = [str(row.get(key, ""))[:180] for key in keys]
            tag = "ok"
            if str(row.get("severity", "")) in {"high", "critical"}:
                tag = "alert"
            if row.get("action") in {"module.denied", "module.error"}:
                tag = "alert"
            kwargs = {"values": values, "tags": (tag,)}
            if row.get("id") not in (None, ""):
                kwargs["iid"] = f"row-{row['id']}"
            tree.insert("", "end", **kwargs)

    def _worker(self, func) -> None:
        def run() -> None:
            try:
                message = func()
            except WraithError as exc:
                message = str(exc)
            except Exception as exc:
                message = type(exc).__name__
            if self._closed:
                return
            try:
                self.root.after(0, lambda: self._after_action(message))
            except self.tk.TclError:
                return

        threading.Thread(target=run, daemon=True).start()

    def _after_action(self, message: str) -> None:
        self.notice.configure(text=message)
        pending = self.actions.consume_pending_force()
        if pending is not None:
            text = (
                f"Force close {pending['exe']} (PID {pending['pid']}) with taskkill /F. "
                "This cannot be undone."
            )
            if self.tk.messagebox.askyesno("Force close", text, parent=self.root):
                self._worker(lambda: self.actions.close_program(
                    pending["finding_id"],
                    pending["pid"],
                    pending["exe"],
                    pending["created"],
                    force=True,
                ))
                return
        self._refresh()

    def _start(self) -> None:
        self._worker(self.actions.start_monitor)

    def _stop(self) -> None:
        self._worker(self.actions.stop_monitor)

    def _login(self) -> None:
        action = getattr(self, "_login_action", "enable")
        self._worker(lambda: self.actions.set_autostart(action))

    def _dryrun(self) -> None:
        self._worker(self.actions.defense_dryrun)

    def _disarm(self) -> None:
        self._worker(self.actions.defense_disarm)

    def _arm(self) -> None:
        try:
            import tkinter.simpledialog as dialog
        except ImportError:
            self.notice.configure(text="Arming from this window needs Tk. Nothing was changed.")
            return
        duration = dialog.askstring(
            "Arm",
            "For how long? Example: 2h. The maximum is 24h.",
            parent=self.root,
        )
        if not duration:
            self.notice.configure(text="Arm cancelled. Nothing was changed.")
            return
        typed = dialog.askstring(
            "Arm",
            "Type ARM to confirm. Automatic actions can run until this expires.",
            parent=self.root,
        )
        if (typed or "").strip() != "ARM":
            self.notice.configure(text="Type ARM to arm. Nothing was changed.")
            return
        self._worker(lambda: self.actions.defense_arm(duration))

    def _relaunch(self) -> None:
        self._worker(self.actions.relaunch_admin)

    def _hold(self) -> None:
        selected = self.findings.selection()
        if not selected:
            self.notice.configure(text="Select a finding first. Nothing was moved.")
            return
        row = self._finding_rows.get(selected[0])
        if row is None:
            self.notice.configure(text="Select a finding first. Nothing was moved.")
            return
        names = suggested_action_names(str(row.get("evidence", "")), str(row.get("source", "")))
        path = path_from_evidence(str(row.get("evidence", "")))
        if "holdfile" not in names or not path:
            self.notice.configure(text="This finding has no file to hold. Nothing was moved.")
            return
        spec = holdfile_spec()
        if not self.tk.messagebox.askyesno("Hold file", confirm_text(spec, path), parent=self.root):
            self.notice.configure(text="Hold cancelled. Nothing was moved.")
            return
        finding_id = int(row["id"])
        self._worker(lambda: self.actions.hold_file(finding_id, path))

    def _selected_finding(self, empty: str):
        selected = self.findings.selection()
        if not selected:
            self.notice.configure(text=empty)
            return None
        row = self._finding_rows.get(selected[0])
        if row is None:
            self.notice.configure(text=empty)
            return None
        return row

    def _block_kind(self, kind: str) -> None:
        row = self._selected_finding("Select a finding first. Nothing was changed.")
        if row is None:
            return
        fields = evidence_fields(str(row.get("evidence", "")))
        if kind == "address":
            remote_ip = fields.get("remote") or fields.get("ip") or ""
            program = ""
            subject = remote_ip
            label = "Address"
        else:
            remote_ip = ""
            program = fields.get("program") or fields.get("exe") or ""
            subject = program
            label = "Program"
        if not subject:
            self.notice.configure(text="This finding has no address or program to block. Nothing was changed.")
            return
        spec = firewallrule_spec()
        if not self.tk.messagebox.askyesno(
            "Block connection", confirm_text(spec, subject, label=label), parent=self.root
        ):
            self.notice.configure(text="Block cancelled. Nothing was changed.")
            return
        finding_id = int(row["id"])
        self._worker(
            lambda: self.actions.block_connection(
                finding_id, remote_ip=remote_ip, program=program
            )
        )

    def _block(self) -> None:
        row = self._selected_finding("Select a finding first. Nothing was changed.")
        if row is None:
            return
        fields = evidence_fields(str(row.get("evidence", "")))
        remote_ip = fields.get("remote") or fields.get("ip") or ""
        program = "" if remote_ip else fields.get("program", "")
        if "firewallrule" not in suggested_action_names(str(row.get("evidence", "")), str(row.get("source", ""))):
            self.notice.configure(text="This finding has no address or program to block. Nothing was changed.")
            return
        subject = remote_ip or program
        spec = firewallrule_spec()
        label = "Address" if remote_ip else "Program"
        if not self.tk.messagebox.askyesno(
            "Block connection", confirm_text(spec, subject, label=label), parent=self.root
        ):
            self.notice.configure(text="Block cancelled. Nothing was changed.")
            return
        finding_id = int(row["id"])
        self._worker(
            lambda: self.actions.block_connection(
                finding_id, remote_ip=remote_ip, program=program
            )
        )

    def _close_program(self) -> None:
        row = self._selected_finding("Select a finding first. Nothing was closed.")
        if row is None:
            return
        fields = evidence_fields(str(row.get("evidence", "")))
        if "closeprogram" not in suggested_action_names(str(row.get("evidence", "")), str(row.get("source", ""))):
            self.notice.configure(text="This finding does not name a program to close. Nothing was closed.")
            return
        try:
            pid = int(fields["pid"])
        except ValueError:
            self.notice.configure(text="This finding does not name a program to close. Nothing was closed.")
            return
        exe = fields["exe"]
        created = fields["created"]
        spec = closeprogram_spec()
        if not self.tk.messagebox.askyesno(
            "Close program",
            confirm_text(spec, f"{exe} (PID {pid})", label="Program"),
            parent=self.root,
        ):
            self.notice.configure(text="Close cancelled. Nothing was closed.")
            return
        finding_id = int(row["id"])
        self._worker(lambda: self.actions.close_program(finding_id, pid, exe, created))

    def _selfcheck(self) -> None:
        self._worker(self.actions.run_selfcheck)

    def _lockdown(self) -> None:
        from wraith.actions.registry import lockdown_spec

        if not self.tk.messagebox.askyesno(
            "Lockdown",
            confirm_text(lockdown_spec(), "this computer", label="Target")
            + " Closed programs are not restarted by Restore.",
            parent=self.root,
        ):
            self.notice.configure(text="Lockdown cancelled. Nothing was changed.")
            return
        self._worker(self.actions.lockdown_start)

    def _lock_restore(self) -> None:
        if not self.tk.messagebox.askyesno(
            "Restore",
            "Turn the network back on and remove this lockdown's firewall rules. "
            "Closed programs stay closed. This needs an administrator.",
            parent=self.root,
        ):
            self.notice.configure(text="Lockdown stays active. Nothing was changed.")
            return
        self._worker(self.actions.lockdown_restore)

    def _offline(self) -> None:
        spec = offline_spec()
        if not self.tk.messagebox.askyesno(
            "Go offline",
            confirm_text(spec, "adapters that are up", label="Target"),
            parent=self.root,
        ):
            self.notice.configure(text="Offline cancelled. Nothing was changed.")
            return
        self._worker(self.actions.go_offline)

    def _online(self) -> None:
        if not self.tk.messagebox.askyesno(
            "Go back online",
            "Turn back on only the adapters offline mode turned off. This needs an administrator.",
            parent=self.root,
        ):
            self.notice.configure(text="Still offline. Nothing was changed.")
            return
        self._worker(self.actions.go_online)

    def _undo(self) -> None:
        selected = self.action_runs.selection()
        if not selected:
            self.notice.configure(text="Select an action first. Nothing was restored.")
            return
        row = self._action_rows.get(selected[0])
        if row is None or not row.get("can_undo"):
            self.notice.configure(text="That action cannot be undone. Nothing was restored.")
            return
        summary = str(row.get("summary", "this action"))
        name = str(row.get("action_name", ""))
        if name == "firewallrule":
            prompt = f"Delete the WRAITH firewall rule. This undoes: {summary}."
        elif name == "offline":
            prompt = f"Turn the recorded adapters back on. This undoes: {summary}."
        else:
            prompt = f"Move the held file back to its original path. This undoes: {summary}."
        if not self.tk.messagebox.askyesno("Undo", prompt, parent=self.root):
            self.notice.configure(text="Undo cancelled. Nothing was restored.")
            return
        run_id = int(row["id"])
        self._worker(lambda: self.actions.undo_action(run_id))

    def _vault(self) -> None:
        password = self.password.get()
        confirm = self.confirm.get()
        self.password.delete(0, "end")
        self.confirm.delete(0, "end")
        self._worker(lambda: self.actions.submit_vault(password, confirm))
