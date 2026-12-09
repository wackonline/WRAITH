"""Import cost and the single monitor check list. Behavior is unchanged."""

import os
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _py(script: str, *, extra_env: dict | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(script)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_monitor_and_tk_do_not_load_heavy_modules():
    result = _py(
        """
        import sys
        import types
        import wraith.cli
        import wraith.monitor.loop
        try:
            import tkinter
        except ModuleNotFoundError:
            tk = types.ModuleType("tkinter")
            ttk = types.ModuleType("tkinter.ttk")
            tk.ttk = ttk
            tk.TclError = Exception
            sys.modules["tkinter"] = tk
            sys.modules["tkinter.ttk"] = ttk
        import wraith.dashboard.tkapp
        banned = ("cryptography", "http.server", "tarfile", "wraith.backup", "wraith.secrets")
        found = [name for name in banned if name in sys.modules]
        if found:
            raise SystemExit("loaded " + ",".join(found))
        """
    )
    assert result.returncode == 0, result.stderr


def test_monitor_cycle_stays_free_of_vault_and_http(tmp_path):
    home = tmp_path / "home"
    result = _py(
        f"""
        import sys
        from pathlib import Path
        from wraith.core.lifecycle import WraithCore
        from wraith.monitor.loop import serve
        home = Path({str(home)!r})
        with WraithCore.initialize(home) as core:
            assert "wraith.secrets" not in sys.modules
            assert "cryptography" not in sys.modules
            assert serve(core, pause=lambda _seconds: None, max_cycles=1) == 0
        banned = ("cryptography", "http.server", "tarfile", "wraith.backup", "wraith.secrets")
        found = [name for name in banned if name in sys.modules]
        if found:
            raise SystemExit("loaded " + ",".join(found))
        """
    )
    assert result.returncode == 0, result.stderr


def test_backup_command_imports_and_runs(tmp_path):
    home = tmp_path / "home"
    archive = tmp_path / "out.tar"
    result = _py(
        f"""
        import sys
        from wraith.cli import main
        home = {str(home)!r}
        archive = {str(archive)!r}
        assert main(["--home", home, "init"]) == 0
        assert "wraith.backup" not in sys.modules
        assert "tarfile" not in sys.modules
        assert main(["--home", home, "backup", "export", "--to", archive]) == 0
        assert "wraith.backup" in sys.modules
        assert "tarfile" in sys.modules
        """
    )
    assert result.returncode == 0, result.stderr
    assert archive.is_file()


def test_secret_command_imports_and_runs(tmp_path):
    home = tmp_path / "home"
    result = _py(
        f"""
        import os
        import sys
        from wraith.cli import main
        home = {str(home)!r}
        assert main(["--home", home, "init"]) == 0
        assert "wraith.secrets" not in sys.modules
        assert "cryptography" not in sys.modules
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"correct-horse\\ncorrect-horse\\n")
        os.close(write_fd)
        os.environ["WRAITH_PASSPHRASE_FD"] = str(read_fd)
        assert main(["--home", home, "secret", "init"]) == 0
        assert "wraith.secrets" in sys.modules
        assert "cryptography" in sys.modules
        """
    )
    assert result.returncode == 0, result.stderr


def test_dashboard_browser_imports_and_serves(tmp_path):
    home = tmp_path / "home"
    result = _py(
        f"""
        import sys
        import threading
        from pathlib import Path
        from wraith.cli import main
        home = Path({str(home)!r})
        assert main(["--home", str(home), "init"]) == 0
        assert "http.server" not in sys.modules
        assert "webbrowser" not in sys.modules
        from wraith.dashboard.server import serve_dashboard
        assert "http.server" in sys.modules
        assert "webbrowser" not in sys.modules
        import webbrowser
        holder = {{}}
        ready = threading.Event()

        def open_and_stop(url):
            holder["url"] = url
            holder["server"].shutdown()

        webbrowser.open = open_and_stop

        def run():
            serve_dashboard(home, mode="browser", httpd_out=holder, ready=ready)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        if not ready.wait(5):
            raise SystemExit("dashboard did not start")
        thread.join(5)
        if thread.is_alive():
            raise SystemExit("dashboard did not stop")
        if "webbrowser" not in sys.modules:
            raise SystemExit("browser mode did not import webbrowser")
        if not str(holder.get("url", "")).startswith("http://127.0.0.1:"):
            raise SystemExit("browser url was not local")
        """
    )
    assert result.returncode == 0, result.stderr


def test_checks_match_the_registry(home):
    from wraith.checks import CHECKS
    from wraith.core.lifecycle import WraithCore
    from wraith.core.registry import monitor_check_names
    from wraith.db.baselines import CHECKS as baseline_checks
    from wraith.monitor.loop import serve

    with WraithCore.initialize(home) as core:
        names = CHECKS()
        assert names == (
            "files",
            "startup",
            "network",
            "logins",
            "antivirus",
            "decoys",
            "processes",
            "connections",
            "integrity",
        )
        assert names == monitor_check_names()
        assert baseline_checks() == names
        assert serve.__module__ == "wraith.monitor.loop"
    assert "actions" not in names
    assert "self_check" not in names
