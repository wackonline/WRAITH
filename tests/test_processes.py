"""Process findings and the two-step response. OS calls are mocked."""

import hashlib
from pathlib import Path

import pytest

from wraith.actions.closeprogram import ProcessInfo, taskkill_argv
from wraith.actions.respond import respond_to_new_findings
from wraith.cli import main
from wraith.config import load_config, save_config
from wraith.core.lifecycle import WraithCore
from wraith.db.records import add_finding
from wraith.monitor.processes import (
    build_findings,
    is_temp_path,
    is_user_writable,
    signature_command,
)

ENV = {
    "TEMP": r"C:\Users\A\AppData\Local\Temp",
    "TMP": r"C:\Users\A\AppData\Local\Temp",
    "LOCALAPPDATA": r"C:\Users\A\AppData\Local",
    "APPDATA": r"C:\Users\A\AppData\Roaming",
    "USERPROFILE": r"C:\Users\A",
    "SystemRoot": r"C:\Windows",
}
CREATED = "2026-06-01T12:00:00Z"


def _grant(home: Path, module: str, *permissions: str) -> None:
    for permission in permissions:
        assert main(["--home", str(home), "module", "grant", module, permission]) == 0


def _proc(pid: int, exe: str, created: str = CREATED) -> dict:
    return {"pid": pid, "exe": exe, "created": created, "ppid": 100}


def _cache_box(initial=None):
    store = dict(initial or {})

    def cache_get(path, size, mtime_ns):
        return store.get((path, int(size), int(mtime_ns)))

    return store, cache_get


def _fp(path: str) -> dict:
    return {"size": 4, "mtime_ns": 10, "sha256": "ab" * 32, "readable": True}


def test_temp_and_download_paths_are_case_insensitive(monkeypatch):
    assert is_temp_path(r"c:\users\a\appdata\local\temp\tool.exe", ENV)
    assert is_temp_path(r"%TEMP%\tool.exe", ENV)
    assert is_temp_path(r"C:\Users\A\Downloads\tool.exe", ENV)
    assert is_temp_path(r"C:\WINDOWS\TEMP\tool.exe", ENV)
    assert is_user_writable(r"C:\Users\A\AppData\Roaming\tool.exe", ENV)
    assert not is_temp_path(r"C:\Program Files\tool.exe", ENV)
    assert not is_user_writable(r"C:\Windows\System32\svchost.exe", ENV)
    command = signature_command([r"C:\Users\A\AppData\Local\Temp\a.exe"])
    assert command[:4] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]
    assert "Get-AuthenticodeSignature" in command[-1]
    assert "a.exe" in command[-1]


def test_signature_cache_allowlist_and_one_report(home, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "module", "run", "processes"]) == 1
    _grant(home, "processes", "host:processes", "findings:write")
    path = r"C:\Users\A\AppData\Local\Temp\tool.exe"
    calls = []

    def signer(paths):
        calls.append(list(paths))
        return {paths[0]: "NotSigned"}

    store, cache_get = _cache_box()
    seen = set()
    first, seen_keys, rows = build_findings(
        [_proc(10, path)],
        env=ENV,
        allow={"paths": [], "prefixes": [], "sha256": []},
        seen=seen,
        cache_get=cache_get,
        signer=signer,
        fingerprint=_fp,
    )
    assert len(first) == 1
    assert first[0]["severity"] == "high"
    assert first[0]["rule"] == "temp-or-downloads+unsigned-user"
    assert calls == [[path]]
    for row in rows:
        store[(row["path"], row["size"], row["mtime_ns"])] = row["status"]
    calls.clear()
    second, _, more = build_findings(
        [_proc(11, path, "2026-06-01T12:05:00Z")],
        env=ENV,
        allow={"paths": [], "prefixes": [], "sha256": []},
        seen=set(seen_keys),
        cache_get=cache_get,
        signer=signer,
        fingerprint=_fp,
    )
    assert len(second) == 1
    assert calls == []
    assert more == []
    third, _, _ = build_findings(
        [_proc(10, path)],
        env=ENV,
        allow={"paths": [], "prefixes": [], "sha256": []},
        seen=set(seen_keys),
        cache_get=cache_get,
        signer=signer,
        fingerprint=_fp,
    )
    assert third == []
    allowed, _, _ = build_findings(
        [_proc(12, path, "2026-06-01T13:00:00Z")],
        env=ENV,
        allow={"paths": [path.lower()], "prefixes": [], "sha256": []},
        seen=set(),
        cache_get=cache_get,
        signer=signer,
        fingerprint=_fp,
    )
    assert allowed == []
    monkeypatch.setattr(
        "wraith.modules.processes_check.collect_processes",
        lambda: [_proc(12, path, "2026-06-01T13:00:00Z")],
    )
    monkeypatch.setattr(
        "wraith.modules.processes_check.query_signatures",
        lambda paths, runner=None: {item: "NotSigned" for item in paths},
    )
    monkeypatch.setattr(
        "wraith.core.lifecycle.RunContext.process_env",
        lambda self: dict(ENV),
    )
    assert main(["--home", str(home), "module", "run", "processes"]) == 0
    with WraithCore.open(home) as core:
        assert core.conn.execute("SELECT COUNT(*) AS n FROM action_runs").fetchone()["n"] == 0


def test_unsigned_only_is_medium_and_signed_temp_is_medium():
    calls = []

    def signer(paths):
        calls.append(list(paths))
        return {path: "Valid" for path in paths}

    roaming = r"C:\Users\A\AppData\Roaming\tool.exe"
    findings, _, _ = build_findings(
        [_proc(3, roaming)],
        env=ENV,
        allow={"paths": [], "prefixes": [], "sha256": []},
        seen=set(),
        cache_get=lambda *_a: "NotSigned",
        signer=signer,
        fingerprint=_fp,
    )
    assert findings[0]["severity"] == "medium"
    assert findings[0]["rule"] == "unsigned-user"
    assert calls == []
    downloads = r"C:\Users\A\Downloads\tool.exe"
    signed, _, _ = build_findings(
        [_proc(4, downloads)],
        env=ENV,
        allow={"paths": [], "prefixes": [], "sha256": []},
        seen=set(),
        cache_get=lambda *_a: "Valid",
        signer=signer,
        fingerprint=_fp,
    )
    assert signed[0]["severity"] == "medium"
    assert signed[0]["rule"] == "temp-or-downloads"


def test_two_step_policy_respects_state_and_gates(home, tmp_path, monkeypatch):
    assert main(["--home", str(home), "init"]) == 0
    target = tmp_path / "tool.exe"
    target.write_bytes(b"tool")
    digest = hashlib.sha256(b"tool").hexdigest()
    evidence = (
        f"pid: 4321 | exe: {target} | created: {CREATED} | sha256: {digest} | "
        f"signature: NotSigned | rule: temp-or-downloads | path: {target} | ppid: 4"
    )
    calls = []

    def runner(argv):
        calls.append(list(argv))
        return 0, "ok", ""

    monkeypatch.setattr("wraith.actions.closeprogram.run_argv", runner)
    monkeypatch.setattr(
        "wraith.actions.holdfile.holding_dir", lambda: tmp_path / "holding"
    )

    def lookup(pid):
        return ProcessInfo(
            pid=pid,
            exe=str(target),
            created=CREATED,
            name="tool.exe",
            username="OPERATOR",
        )

    with WraithCore.open(home) as core:
        finding_id = add_finding(
            core.conn,
            title="process temp-or-downloads: tool.exe",
            severity="medium",
            disposition="verified",
            evidence=evidence,
            source_module="processes",
        )
        assert respond_to_new_findings(core, since_id=finding_id - 1, lookup=lookup) == []
    assert target.is_file()
    assert calls == []

    assert main(["--home", str(home), "defense", "dryrun"]) == 0
    with WraithCore.open(home) as core:
        respond_to_new_findings(core, since_id=finding_id - 1, lookup=lookup)
        rows = core.conn.execute(
            "SELECT action_name, status, summary FROM action_runs ORDER BY id"
        ).fetchall()
    assert [row["action_name"] for row in rows] == ["closeprogram", "holdfile"]
    assert all(row["status"] == "dry_run" for row in rows)
    assert target.is_file()
    assert calls == []

    assert main(["--home", str(home), "defense", "arm", "--for", "2h", "--yes"]) == 0
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        respond_to_new_findings(core, since_id=finding_id - 1, lookup=lookup)
        skipped = core.conn.execute(
            "SELECT summary FROM action_runs WHERE action_name = 'closeprogram'"
        ).fetchone()
    assert "not granted" in skipped["summary"]
    assert calls == []

    assert main(["--home", str(home), "respond", "auto", "enable", "closeprogram"]) == 1
    assert (
        main(
            [
                "--home",
                str(home),
                "respond",
                "auto",
                "enable",
                "closeprogram",
                "--i-understand",
            ]
        )
        == 0
    )
    _grant(home, "actions", "action:closeprogram", "action:holdfile")
    assert main(["--home", str(home), "respond", "auto", "enable", "holdfile"]) == 0

    seen = {"n": 0}

    def closing_lookup(pid):
        seen["n"] += 1
        if seen["n"] == 1:
            return ProcessInfo(
                pid=pid, exe=str(target), created=CREATED, name="tool.exe", username="OPERATOR"
            )
        return None

    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        respond_to_new_findings(
            core, since_id=finding_id - 1, lookup=closing_lookup, current_user="OPERATOR"
        )
        assert calls == [taskkill_argv(4321, force=False)]
    assert not any("/F" in part for argv in calls for part in argv)
    assert not target.exists()

    changed = tmp_path / "changed.exe"
    changed.write_bytes(b"tool")
    changed_evidence = evidence.replace(str(target), str(changed)).replace(digest, "aa" * 32)
    calls.clear()
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        other = add_finding(
            core.conn,
            title="process temp-or-downloads: changed.exe",
            severity="medium",
            disposition="verified",
            evidence=changed_evidence,
            source_module="processes",
        )
        respond_to_new_findings(
            core,
            since_id=other - 1,
            current_user="OPERATOR",
            lookup=lambda pid: None
            if calls
            else ProcessInfo(
                pid=pid, exe=str(changed), created=CREATED, name="changed.exe", username="OPERATOR"
            ),
        )
    assert changed.is_file()
    assert calls == [taskkill_argv(4321, force=False)]

    reused = tmp_path / "reused.exe"
    reused.write_bytes(b"tool")
    reused_evidence = (
        f"pid: 77 | exe: {reused} | created: {CREATED} | sha256: {digest} | "
        f"signature: NotSigned | rule: unsigned-user | path: {reused} | ppid: 1"
    )
    calls.clear()
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        third = add_finding(
            core.conn,
            title="process unsigned-user: reused.exe",
            severity="medium",
            disposition="verified",
            evidence=reused_evidence,
            source_module="processes",
        )

        def reused_lookup(_pid):
            return ProcessInfo(
                pid=77,
                exe=str(reused),
                created="1999-01-01T00:00:00Z",
                name="reused.exe",
                username="OPERATOR",
            )

        respond_to_new_findings(
            core, since_id=third - 1, lookup=reused_lookup, current_user="OPERATOR"
        )
    assert calls == []
    assert reused.is_file()
    calls.clear()
    system = tmp_path / "svchost.exe"
    system.write_bytes(b"tool")
    system_evidence = (
        f"pid: 4 | exe: {system} | created: {CREATED} | sha256: {digest} | "
        f"signature: NotSigned | rule: unsigned-user | path: {system} | ppid: 0"
    )
    with WraithCore.open(home) as core:
        core.conn.execute("DELETE FROM action_runs")
        core.conn.commit()
        fourth = add_finding(
            core.conn,
            title="process unsigned-user: svchost.exe",
            severity="medium",
            disposition="verified",
            evidence=system_evidence,
            source_module="processes",
        )
        respond_to_new_findings(
            core,
            since_id=fourth - 1,
            current_user="OPERATOR",
            lookup=lambda pid: ProcessInfo(
                pid=pid, exe=str(system), created=CREATED, name="svchost.exe", username="OPERATOR"
            ),
        )
    assert calls == []
    assert system.is_file()


def test_sha_allowlist_suppresses(tmp_path):
    path = r"C:\Users\A\Downloads\ok.exe"
    digest = "cd" * 32
    findings, _, _ = build_findings(
        [_proc(8, path)],
        env=ENV,
        allow={"paths": [], "prefixes": [], "sha256": [digest]},
        seen=set(),
        cache_get=lambda *_a: "NotSigned",
        signer=lambda _paths: {},
        fingerprint=lambda _path: {
            "size": 2,
            "mtime_ns": 3,
            "sha256": digest,
            "readable": True,
        },
    )
    assert findings == []
