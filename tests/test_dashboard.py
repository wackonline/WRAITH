"""Dashboard token, vault form, status, and shortcut command text."""

import http.client
import os
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest

from wraith.cli import main
from wraith.core.lifecycle import WraithCore
from wraith.dashboard.page import render_page
from wraith.dashboard.server import close_app_window, serve_dashboard
from wraith.dashboard.window import (
    APP_ID,
    fallback_reason,
    frontend_choice,
    icon_path,
    set_app_user_model_id,
    webview2_runtime_present,
)
from wraith.dashboard.shortcut import (
    powershell_shortcut_script,
    shortcut_spec,
    vbs_launcher,
)
from wraith.dashboard.theme import ALERT, BG, GREEN, REFRESH_MS, VIOLET, css_text
from wraith.dashboard.tkapp import DashboardActions
from wraith.dashboard.token import new_token, token_ok
from wraith.dashboard.vaultform import validate_passphrase
from wraith.dashboard.view import collect_view
from wraith.db.records import add_finding
from wraith.errors import WraithError
from wraith.monitor.autostart import login_command
from wraith.monitor.launch import monitor_argv
from wraith.monitor.process import monitor_is_running
from wraith.passphrase import read_passphrase


def test_token_must_match():
    token = new_token()
    assert token_ok(token, token)
    assert not token_ok(token, token + "x")
    assert not token_ok("", token)
    assert not token_ok(token, "")
    assert not token_ok("nope", token)


def test_passphrase_rules():
    with pytest.raises(WraithError, match="did not match"):
        validate_passphrase("123456789012", "123456789013", creating=True)
    with pytest.raises(WraithError, match="at least 12"):
        validate_passphrase("short-pass", "short-pass", creating=True)
    with pytest.raises(WraithError, match="empty"):
        validate_passphrase("", "", creating=False)
    with pytest.raises(WraithError, match="too long"):
        validate_passphrase("x" * 1025, "x" * 1025, creating=False)
    chosen = validate_passphrase("phrase-YELLOW-88", "phrase-YELLOW-88", creating=True)
    assert chosen == "phrase-YELLOW-88"
    unlocked = validate_passphrase("short", "short", creating=False)
    assert unlocked == "short"


def test_passphrase_prompt_says_typing_is_hidden(monkeypatch):
    seen: list[str] = []

    def fake(prompt: str = "") -> str:
        seen.append(prompt)
        return "123456789012"

    monkeypatch.setattr("wraith.passphrase.getpass.getpass", fake)
    assert read_passphrase(confirm=True) == "123456789012"
    assert len(seen) == 2
    assert all("typing is hidden" in prompt for prompt in seen)


def test_status_reports_running_last_check_and_grants(home):
    assert main(["--home", str(home), "init"]) == 0
    assert (
        main(["--home", str(home), "module", "grant", "files", "host:files"]) == 0
    )
    assert (
        main(["--home", str(home), "module", "grant", "files", "findings:write"]) == 0
    )
    (home / "monitor.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
    with WraithCore.open(home) as core:
        core.conn.execute(
            """
            INSERT INTO module_runs (module_name, started_at, finished_at, status, detail)
            VALUES ('files', '2026-01-01T00:00:00Z', '2026-01-01T00:00:05Z', 'ok', '')
            """
        )
        add_finding(
            core.conn,
            title="older finding",
            severity="low",
            disposition="verified",
        )
        add_finding(
            core.conn,
            title="newer finding",
            severity="high",
            disposition="verified",
        )
        view = collect_view(core)
    assert view["monitor_running"] is True
    assert view["last_check"] == "2026-01-01T00:00:05Z"
    by_name = {item["name"]: item for item in view["checks"]}
    assert by_name["files"]["granted"] is True
    assert by_name["startup"]["granted"] is False
    assert "host:startup" in by_name["startup"]["missing"]
    assert view["findings"][0]["title"] == "newer finding"
    assert view["audit_valid"] is True
    page = render_page(view, "")
    assert 'href="/style.css"' in page
    assert "<style" not in page
    assert "newer finding" in page
    assert page.index("newer finding") < page.index("older finding")


def test_page_escapes_finding_text():
    view = {
        "owner": "OPERATOR",
        "home": "C:/data",
        "monitor_running": False,
        "last_check": None,
        "checks": [{"name": "files", "granted": False, "missing": ["host:files"]}],
        "findings": [
            {
                "created_at": "2026-01-01T00:00:00Z",
                "severity": "low",
                "disposition": "verified",
                "title": "<script>",
                "source": "files",
            }
        ],
        "audit_valid": True,
        "audit_detail": "1 events",
        "audit_head": "ab",
        "events": [],
        "vault_exists": False,
        "autostart": False,
    }
    page = render_page(view, "")
    assert "<script>" not in page
    assert "&lt;script&gt;" in page


def test_shortcut_command_uses_pythonw_and_hidden_launch():
    home = Path(r"C:\Users\<you>\.wraith")
    spec = shortcut_spec(home, interpreter=Path(r"C:\venv\Scripts\pythonw.exe"))
    assert spec["target"].endswith("pythonw.exe")
    assert "dashboard" in spec["arguments"]
    assert str(home) in spec["arguments"]
    script = powershell_shortcut_script(
        Path(r"C:\Users\<you>\Desktop") / spec["name"],
        spec["target"],
        spec["arguments"],
    )
    assert "WScript.Shell" in script
    assert "pythonw.exe" in script
    assert "WindowStyle = 7" in script
    vbs = vbs_launcher(spec["target"], spec["arguments"])
    assert "Wscript.Shell" in vbs
    assert ", 0, False" in vbs
    assert "passphrase" not in script
    assert "passphrase" not in vbs


def test_login_and_monitor_commands_prefer_pythonw(tmp_path, monkeypatch):
    pythonw = Path(r"C:\venv\Scripts\pythonw.exe")
    monkeypatch.setattr(
        "wraith.monitor.autostart.windowless_interpreter", lambda: pythonw
    )
    monkeypatch.setattr("wraith.monitor.launch.windowless_interpreter", lambda: pythonw)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    default = (tmp_path / ".wraith").resolve()
    command = login_command(default)
    assert "pythonw.exe" in command
    assert command.endswith("-m wraith monitor start")
    argv = monitor_argv(tmp_path / "data")
    assert argv[0].endswith("pythonw.exe")
    assert argv[-2:] == ["monitor", "start"]


def test_shortcut_create_writes_nothing_off_windows(home, capsys):
    if sys.platform == "win32":
        pytest.skip("Windows writes a desktop shortcut")
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "shortcut", "create"]) == 1
    assert "Nothing was written" in capsys.readouterr().err


def test_dashboard_token_and_vault_form_do_not_keep_the_passphrase(home):
    secret = "phrase-YELLOW-8811-boat"
    assert main(["--home", str(home), "init"]) == 0
    ready = threading.Event()
    holder: dict = {}
    thread = threading.Thread(
        target=lambda: serve_dashboard(home, httpd_out=holder, ready=ready),
        daemon=True,
    )
    thread.start()
    assert ready.wait(5)
    server = holder["server"]
    port = int(server.server_address[1])
    token = server.token
    launched: list[Path] = []
    conn = None

    def fake_launch(path: Path) -> None:
        launched.append(path)

    import wraith.dashboard.server as server_mod

    original_launch = server_mod.launch_monitor
    server_mod.launch_monitor = fake_launch
    try:
        assert server.server_address[0] == "127.0.0.1"
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/")
        denied = conn.getresponse()
        denied.read()
        assert denied.status == 404

        conn.request("GET", "/?token=" + token)
        opened = conn.getresponse()
        opened.read()
        assert opened.status == 303
        cookie = opened.getheader("Set-Cookie") or ""
        assert token in cookie
        assert "HttpOnly" in cookie

        conn.request("GET", "/", headers={"Cookie": f"wraith_session={token}"})
        page = conn.getresponse()
        body = page.read().decode("utf-8")
        assert page.status == 200
        assert "Monitor: stopped" in body
        assert "files: not granted" in body
        assert "Chain: valid" in body

        conn.request("GET", "/style.css", headers={"Cookie": f"wraith_session={token}"})
        style = conn.getresponse()
        css = style.read().decode("utf-8")
        assert style.status == 200
        assert "font-family" in css

        mismatch = urlencode(
            {"passphrase": secret, "confirm": "not-the-same"}
        ).encode("utf-8")
        conn.request(
            "POST",
            "/vault",
            body=mismatch,
            headers={
                "Cookie": f"wraith_session={token}",
                "Content-Type": "application/x-www-form-urlencoded",
                "Content-Length": str(len(mismatch)),
            },
        )
        posted = conn.getresponse()
        posted.read()
        assert posted.status == 303
        conn.request("GET", "/", headers={"Cookie": f"wraith_session={token}"})
        after = conn.getresponse().read().decode("utf-8")
        assert "did not match" in after
        assert secret not in after
        assert not (home / "secrets" / "vault.bin").exists()

        conn.request(
            "POST",
            "/monitor/start",
            body=b"",
            headers={
                "Cookie": f"wraith_session={token}",
                "Content-Length": "0",
            },
        )
        started = conn.getresponse()
        started.read()
        assert started.status == 303
        assert launched and launched[0] == home
        conn.request("GET", "/", headers={"Cookie": f"wraith_session={token}"})
        started_page = conn.getresponse().read().decode("utf-8")
        assert "Monitor start requested." in started_page
        assert secret not in started_page
    finally:
        if conn is not None:
            conn.close()
        server_mod.launch_monitor = original_launch
        server.shutdown()
        thread.join(5)
        server.server_close()

    log = home / "logs" / "wraith.log"
    if log.exists():
        assert secret not in log.read_text(encoding="utf-8")
    assert secret.encode() not in (home / "wraith.db").read_bytes()


def test_window_is_used_only_when_pywebview_and_webview2_exist():
    assert (
        frontend_choice(browser=False, have_pywebview=True, have_webview2=True)
        == "window"
    )
    assert (
        frontend_choice(browser=True, have_pywebview=True, have_webview2=True)
        == "browser"
    )
    assert (
        frontend_choice(browser=False, have_pywebview=False, have_webview2=True)
        == "browser"
    )
    assert (
        frontend_choice(browser=False, have_pywebview=True, have_webview2=False)
        == "browser"
    )
    missing = fallback_reason(
        browser=False, have_pywebview=False, have_webview2=False
    )
    assert "pip install -e .[app]" in missing
    assert "WebView2" in fallback_reason(
        browser=False, have_pywebview=True, have_webview2=False
    )


def test_webview2_check_reads_files_and_does_not_require_windows(tmp_path):
    if sys.platform != "win32":
        assert webview2_runtime_present() is False
    runtime = tmp_path / "Application" / "120.0.2210.91"
    runtime.mkdir(parents=True)
    (runtime / "msedgewebview2.exe").write_bytes(b"")
    assert webview2_runtime_present(roots=[tmp_path / "Application"], reg=object())

    class _Reg:
        HKEY_CURRENT_USER = "HKCU"
        HKEY_LOCAL_MACHINE = "HKLM"
        KEY_READ = 0x20019
        KEY_SET_VALUE = 0x0002

        def __init__(self):
            self.accesses: list[int] = []

        def OpenKey(self, _hive, _subkey, reserved=0, access=0):
            self.accesses.append(access)
            if access & self.KEY_SET_VALUE:
                raise AssertionError("write access")
            return self

        def QueryValueEx(self, _key, name):
            assert name == "pv"
            return "120.0.2210.91", 1

        def CloseKey(self, _key):
            return None

        def SetValueEx(self, *_args):
            raise AssertionError("SetValueEx")

    reg = _Reg()
    assert webview2_runtime_present(roots=[], reg=reg) is True
    assert reg.accesses
    assert set(reg.accesses) == {reg.KEY_READ}


def test_taskbar_id_is_skipped_off_windows():
    assert APP_ID == "WRAITH.Dashboard"
    if sys.platform != "win32":
        assert set_app_user_model_id() is False
    assert icon_path().is_file()
    header = icon_path().read_bytes()[:4]
    assert header == b"\x00\x00\x01\x00"


def test_shortcut_script_can_carry_the_icon():
    script = powershell_shortcut_script(
        Path(r"C:\Users\<you>\Desktop\WRAITH Dashboard.lnk"),
        r"C:\venv\Scripts\pythonw.exe",
        "-m wraith dashboard",
        icon=r"C:\WRAITH\wraith\wraith\dashboard\wraith.ico",
    )
    assert "IconLocation" in script
    assert "wraith.ico,0" in script
    assert "pythonw.exe" in script


def test_closing_the_window_does_not_stop_the_monitor(home):
    assert main(["--home", str(home), "init"]) == 0
    (home / "monitor.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
    assert monitor_is_running(home)
    ready = threading.Event()
    holder: dict = {}
    thread = threading.Thread(
        target=lambda: serve_dashboard(home, httpd_out=holder, ready=ready),
        daemon=True,
    )
    thread.start()
    assert ready.wait(5)
    server = holder["server"]
    close_app_window(server)
    thread.join(5)
    assert not thread.is_alive()
    assert (home / "monitor.pid").read_text(encoding="utf-8").strip() == str(os.getpid())
    assert not (home / "monitor.stop").exists()
    assert monitor_is_running(home)
    server.server_close()


def test_dashboard_and_app_choose_window_unless_browser_is_requested(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    seen: list[str] = []

    def fake(path, mode: str) -> None:
        seen.append(mode)

    monkeypatch.setattr("wraith.cli.open_ui", fake)
    assert main(["--home", str(home), "dashboard"]) == 0
    assert main(["--home", str(home), "app"]) == 0
    assert main(["--home", str(home), "dashboard", "--browser"]) == 0
    assert main(["--home", str(home), "app", "--rich"]) == 0
    assert seen == ["tk", "tk", "browser", "rich"]


def test_theme_uses_green_for_text_and_violet_for_headings():
    css = css_text()
    assert BG in css
    assert GREEN in css
    assert VIOLET in css
    assert ALERT in css
    assert "font-family" in css
    assert "animation" not in css
    assert REFRESH_MS >= 5000


def test_tk_actions_do_not_keep_the_passphrase_or_stop_the_monitor(home, monkeypatch):
    secret = "phrase-YELLOW-8811-boat"
    assert main(["--home", str(home), "init"]) == 0
    (home / "monitor.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
    actions = DashboardActions(home)
    message = actions.submit_vault(secret, "not-the-same")
    assert "did not match" in message
    assert secret not in repr(actions.__dict__)
    assert not (home / "secrets" / "vault.bin").exists()
    started: list[Path] = []
    monkeypatch.setattr(
        "wraith.dashboard.tkapp.launch_monitor", lambda path: started.append(path)
    )
    assert actions.start_monitor() == "Monitor start requested."
    assert started == [home]
    actions.close()
    assert (home / "monitor.pid").read_text(encoding="utf-8").strip() == str(os.getpid())
    assert not (home / "monitor.stop").exists()
    assert monitor_is_running(home)
    view = actions.snapshot()
    assert view["monitor_running"] is True
    assert view["checks"][0]["name"] == "files"


def test_browser_answers_the_first_request_promptly(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    elapsed: list[float] = []

    def fake_open(url: str) -> None:
        from urllib.parse import parse_qs, urlparse

        parsed = urlparse(url)
        token = parse_qs(parsed.query)["token"][0]
        started = time.perf_counter()
        conn = http.client.HTTPConnection("127.0.0.1", parsed.port, timeout=2)
        conn.request("GET", "/?token=" + token)
        response = conn.getresponse()
        response.read()
        conn.close()
        elapsed.append(time.perf_counter() - started)
        assert response.status == 303
        close_app_window(holder["server"])

    holder: dict = {}
    monkeypatch.setattr("webbrowser.open", fake_open)
    serve_dashboard(home, mode="browser", httpd_out=holder)
    assert elapsed and elapsed[0] < 2.0
