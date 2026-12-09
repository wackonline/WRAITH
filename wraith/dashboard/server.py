"""Localhost dashboard server.

Binds to 127.0.0.1 only. Each launch has its own token. Request lines are
not logged, so a passphrase posted to /vault is not written to the log.
"""

from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from wraith.core.lifecycle import WraithCore
from wraith.dashboard.controls import apply_autostart, apply_vault, launch_monitor
from wraith.dashboard.page import css, render_page
from wraith.dashboard.token import new_token, token_ok
from wraith.dashboard.view import collect_view
from wraith.errors import WraithError
from wraith.logging import get_logger, setup_logging
from wraith.monitor.autostart import autostart_enabled
from wraith.monitor.loop import stop_running_monitor
from wraith.monitor.process import monitor_is_running

BIND = "127.0.0.1"
_MAX_BODY = 4096


def close_app_window(server: HTTPServer) -> None:
    """Stop the local page. Does not write the monitor stop file."""
    server.shutdown()


class DashboardServer(ThreadingMixIn, HTTPServer):
    """Requests run on daemon threads so the accept loop is not blocked."""

    daemon_threads = True
    allow_reuse_address = False
    home: Path
    token: str
    notice: str


class Handler(BaseHTTPRequestHandler):
    server: DashboardServer
    protocol_version = "HTTP/1.0"

    def version_string(self) -> str:
        return "WRAITH"

    def log_message(self, fmt: str, *args: object) -> None:
        return None

    def do_GET(self) -> None:
        if not self._host_ok():
            self._text(404, "not found")
            return
        parsed = urlparse(self.path)
        if parsed.path == "/style.css":
            if not self._cookie_ok():
                self._text(404, "not found")
                return
            self._bytes(200, "text/css; charset=utf-8", css().encode("utf-8"))
            return
        if parsed.path not in {"", "/"}:
            self._text(404, "not found")
            return
        offered = (parse_qs(parsed.query).get("token") or [""])[0]
        if token_ok(offered, self.server.token):
            self._redirect("/", set_cookie=True)
            return
        if not self._cookie_ok():
            self._text(404, "not found")
            return
        self._page()

    def do_POST(self) -> None:
        if not self._host_ok() or not self._cookie_ok():
            self._text(404, "not found")
            return
        path = urlparse(self.path).path
        try:
            fields = self._form()
            notice = self._act(path, fields)
        except WraithError as exc:
            notice = str(exc)
        self.server.notice = notice
        self._redirect("/")

    def _act(self, path: str, fields: dict[str, str]) -> str:
        home = self.server.home
        if path == "/monitor/start":
            launch_monitor(home)
            return "Monitor start requested."
        if path == "/monitor/stop":
            with WraithCore.open(home) as core:
                stop_running_monitor(core)
            return "Monitor stop requested."
        if path == "/vault":
            with WraithCore.open(home) as core:
                return apply_vault(
                    core,
                    fields.get("passphrase", ""),
                    fields.get("confirm", ""),
                )
        if path == "/autostart":
            with WraithCore.open(home) as core:
                return apply_autostart(core, fields.get("action", ""))
        raise WraithError("unknown action")

    def _page(self) -> None:
        with WraithCore.open(self.server.home) as core:
            view = collect_view(core)
        view["autostart"] = autostart_enabled()
        notice = self.server.notice
        self.server.notice = ""
        body = render_page(view, notice).encode("utf-8")
        self._bytes(200, "text/html; charset=utf-8", body)

    def _form(self) -> dict[str, str]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise WraithError("form was refused") from exc
        if length < 0 or length > _MAX_BODY:
            raise WraithError("form was refused")
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        parsed = parse_qs(raw, keep_blank_values=True)
        return {key: values[0] if values else "" for key, values in parsed.items()}

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").split(",")[0].strip()
        port = int(self.server.server_address[1])
        return host in {f"{BIND}:{port}", BIND}

    def _cookie_ok(self) -> bool:
        header = self.headers.get("Cookie") or ""
        offered = ""
        for part in header.split(";"):
            piece = part.strip()
            if piece.startswith("wraith_session="):
                offered = piece.split("=", 1)[1]
                break
        return token_ok(offered, self.server.token)

    def _text(self, status: int, text: str) -> None:
        self._bytes(status, "text/plain; charset=utf-8", text.encode("utf-8"))

    def _bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        set_cookie: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if set_cookie:
            self._cookie_header()
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str, *, set_cookie: bool = False) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        if set_cookie:
            self._cookie_header()
        self.end_headers()

    def _cookie_header(self) -> None:
        self.send_header(
            "Set-Cookie",
            f"wraith_session={self.server.token}; HttpOnly; SameSite=Strict; Path=/",
        )


def wait_until_listening(port: int, timeout: float = 2.0) -> None:
    """Return once 127.0.0.1 accepts a connection, or raise."""
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection((BIND, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise WraithError("dashboard server did not start listening")


def _serve_loop(server: HTTPServer) -> None:
    try:
        server.serve_forever()
    finally:
        server.server_close()


def _start_background(server: HTTPServer) -> threading.Thread:
    thread = threading.Thread(
        target=_serve_loop, args=(server,), name="wraith-dashboard", daemon=True
    )
    thread.start()
    wait_until_listening(int(server.server_address[1]))
    return thread


def _note(home: Path, message: str) -> None:
    """Print a status line and, when the log is available, record it. No token."""
    print(message)
    try:
        from wraith.config import load_config

        setup_logging(home, load_config(home / "config.json"))
        get_logger().info("%s", message)
    except (OSError, WraithError):
        return


def serve_dashboard(
    home: Path,
    *,
    port: int = 0,
    httpd_out: dict | None = None,
    ready: threading.Event | None = None,
    open_browser: bool = False,
    mode: str | None = None,
) -> None:
    """Serve the local page. The token is printed once and is not logged.

    ``mode`` is ``serve`` (tests), ``browser``, ``window``, or ``auto``.
    When ``mode`` is omitted, ``open_browser=True`` means browser and
    ``open_browser=False`` means serve only, so existing callers stay quiet.
    Closing an app window stops this server and leaves the monitor running.
    """
    if mode is None:
        mode = "browser" if open_browser else "serve"
    server = DashboardServer((BIND, port), Handler)
    server.home = home
    server.token = new_token()
    server.notice = ""
    if httpd_out is not None:
        httpd_out["server"] = server
    bound_port = int(server.server_address[1])
    url = f"http://{BIND}:{bound_port}/?token={server.token}"
    print(f"dashboard: {url}")
    print("bind: 127.0.0.1")
    print("Close this window to stop the dashboard. A running monitor keeps going.")
    if mode == "auto":
        from wraith.dashboard.window import (
            fallback_reason,
            frontend_choice,
            pywebview_installed,
            webview2_runtime_present,
        )

        choice = frontend_choice(
            browser=False,
            have_pywebview=pywebview_installed(),
            have_webview2=webview2_runtime_present(),
        )
        reason = fallback_reason(
            browser=False,
            have_pywebview=pywebview_installed(),
            have_webview2=webview2_runtime_present(),
        )
        _note(home, reason)
        mode = choice
    elif mode == "browser":
        _note(home, "Opening the dashboard in the browser.")
    if mode == "window":
        _serve_in_window(server, url, ready)
        return
    if mode == "browser":
        _serve_in_browser(server, url, ready)
        return
    if ready is not None:
        ready.set()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _serve_in_browser(
    server: DashboardServer, url: str, ready: threading.Event | None
) -> None:
    """Start accepting, then open the browser, so the first request is not stalled."""
    import webbrowser

    thread = _start_background(server)
    if ready is not None:
        ready.set()
    try:
        webbrowser.open(url)
        thread.join()
    except KeyboardInterrupt:
        close_app_window(server)
    finally:
        close_app_window(server)
        thread.join(3)


def _serve_in_window(server: DashboardServer, url: str, ready: threading.Event | None) -> None:
    thread = _start_background(server)
    if ready is not None:
        ready.set()
    try:
        from wraith.dashboard.window import open_app_window

        open_app_window(url, server)
    except Exception as exc:
        _note(
            server.home,
            "The app window did not open ("
            + type(exc).__name__
            + "). Opening the browser instead.",
        )
        try:
            import webbrowser

            webbrowser.open(url)
        except OSError:
            pass
        try:
            thread.join()
        except KeyboardInterrupt:
            close_app_window(server)
    finally:
        close_app_window(server)
        thread.join(3)
