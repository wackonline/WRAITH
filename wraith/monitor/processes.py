"""Read this computer's processes. Nothing here closes a program or edits a file."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

from wraith.actions.command import run_argv
from wraith.timeutil import utc_now

MAX_HASH_BYTES = 256 * 1024 * 1024
_CHUNK = 1024 * 1024

LIST_COMMAND = [
    "powershell.exe",
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    "Get-CimInstance Win32_Process | "
    "Select-Object ProcessId,ParentProcessId,ExecutablePath,CreationDate | "
    "ConvertTo-Json -Compress",
]


def signature_command(paths: list[str]) -> list[str]:
    """One Authenticode query for every path. Paths are not passed through a shell."""
    quoted = ",".join("'" + path.replace("'", "''") + "'" for path in paths)
    script = (
        f"$paths=@({quoted}); "
        "Get-AuthenticodeSignature -FilePath $paths | "
        "Select-Object Path,Status | ConvertTo-Json -Compress"
    )
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]


def collect_processes(*, runner=None) -> list[dict]:
    """One process list per call. Other systems return an empty list."""
    if runner is None:
        if sys.platform != "win32":
            return []
        runner = run_argv
    code, out, _err = runner(list(LIST_COMMAND))
    if code != 0 or not out.strip():
        return []
    return parse_process_json(out)


def parse_process_json(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    found = []
    for row in data:
        if not isinstance(row, dict):
            continue
        pid = row.get("ProcessId")
        exe = str(row.get("ExecutablePath") or "").strip()
        created = parse_creation(str(row.get("CreationDate") or ""))
        parent = row.get("ParentProcessId")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            continue
        if not exe or not created:
            continue
        ppid = int(parent) if isinstance(parent, int) and not isinstance(parent, bool) else 0
        found.append({"pid": pid, "exe": exe, "created": created, "ppid": ppid})
    return found


def parse_creation(value: str) -> str:
    text = value.strip()
    if len(text) == 20 and text.endswith("Z") and text[10] == "T":
        return text
    digits = "".join(ch for ch in text if ch.isdigit())
    if len(digits) >= 14 and text[:4].isdigit() and "Date" not in text:
        raw = digits[:14]
        return (
            f"{raw[0:4]}-{raw[4:6]}-{raw[6:8]}T"
            f"{raw[8:10]}:{raw[10:12]}:{raw[12:14]}Z"
        )
    if "Date(" in text:
        start = text.find("Date(") + 5
        end = start
        while end < len(text) and text[end].isdigit():
            end += 1
        if end > start:
            from datetime import datetime, timezone

            stamp = datetime.fromtimestamp(int(text[start:end]) / 1000, timezone.utc)
            return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")
    return ""


def temp_roots(env: dict[str, str] | None = None) -> tuple[str, ...]:
    values = os.environ if env is None else env
    roots: list[str] = []
    for name in ("TEMP", "TMP"):
        if values.get(name, "").strip():
            roots.append(values[name].strip())
    local = values.get("LOCALAPPDATA", "").strip()
    if local:
        roots.append(str(Path(local) / "Temp"))
    profile = values.get("USERPROFILE", "").strip() or values.get("HOME", "").strip()
    if profile:
        roots.append(str(Path(profile) / "Downloads"))
    windir = values.get("SystemRoot", "").strip() or values.get("WINDIR", "").strip()
    if not windir:
        windir = r"C:\Windows"
    roots.append(str(Path(windir) / "Temp"))
    return tuple(roots)


def user_roots(env: dict[str, str] | None = None) -> tuple[str, ...]:
    values = os.environ if env is None else env
    roots: list[str] = []
    for name in ("USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"):
        if values.get(name, "").strip():
            roots.append(values[name].strip())
    return tuple(roots)


def under_any(path: str, roots: tuple[str, ...]) -> bool:
    folded = _norm(path)
    for root in roots:
        base = _norm(root)
        if not base:
            continue
        if folded == base or folded.startswith(base + "\\"):
            return True
    return False


def is_temp_path(path: str, env: dict[str, str] | None = None) -> bool:
    values = _env(env)
    return under_any(_expand(path, values), tuple(_expand(root, values) for root in temp_roots(values)))


def is_user_writable(path: str, env: dict[str, str] | None = None) -> bool:
    values = _env(env)
    return under_any(_expand(path, values), tuple(_expand(root, values) for root in user_roots(values)))


def allowlisted(path: str, digest: str, allow: dict, env: dict[str, str] | None = None) -> bool:
    values = _env(env)
    folded = _norm(_expand(path, values))
    for item in allow.get("paths", ()):
        if folded == _norm(_expand(str(item), values)):
            return True
    for item in allow.get("prefixes", ()):
        if under_any(folded, (_expand(str(item), values),)):
            return True
    if digest and digest.casefold() in {str(item).casefold() for item in allow.get("sha256", ())}:
        return True
    return False


def file_fingerprint(path: str) -> dict:
    """Size, mtime, and SHA-256. Files over 256 MB are not read."""
    target = Path(path)
    try:
        info = target.stat()
    except OSError:
        return {"size": 0, "mtime_ns": 0, "sha256": "skipped", "readable": False}
    size = int(info.st_size)
    mtime_ns = int(getattr(info, "st_mtime_ns", int(info.st_mtime)))
    if not target.is_file() or size > MAX_HASH_BYTES:
        return {"size": size, "mtime_ns": mtime_ns, "sha256": "skipped", "readable": False}
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return {"size": size, "mtime_ns": mtime_ns, "sha256": digest.hexdigest(), "readable": True}


def build_findings(
    processes: list[dict],
    *,
    env: dict[str, str],
    allow: dict,
    seen: set[tuple[int, str]],
    cache_get,
    signer,
    fingerprint=file_fingerprint,
) -> tuple[list[dict], list[tuple[int, str]], list[dict]]:
    """Return findings, newly seen processes, and signature rows to cache.

    ``signer`` is called once, and only with paths that are not already cached.
    """
    pending = []
    needed: list[str] = []
    seen_paths: set[str] = set()
    new_seen: list[tuple[int, str]] = []
    for proc in processes:
        key = (int(proc["pid"]), str(proc["created"]))
        path = str(proc.get("exe") or "")
        if key in seen or not path:
            continue
        if _path_allowed(path, allow, env):
            continue
        temp = is_temp_path(path, env)
        user = is_user_writable(path, env)
        if not temp and not user:
            new_seen.append(key)
            continue
        info = fingerprint(path)
        if allowlisted(path, str(info.get("sha256") or ""), allow, env):
            continue
        cached = cache_get(path, int(info["size"]), int(info["mtime_ns"]))
        if user and cached is None and path not in seen_paths:
            needed.append(path)
            seen_paths.add(path)
        pending.append((proc, info, temp, user, cached))
    fresh: dict[str, str] = {}
    if needed:
        fresh = {str(k): str(v) for k, v in signer(needed).items()}
    findings = []
    cache_rows = []
    for proc, info, temp, user, cached in pending:
        status = cached if cached is not None else fresh.get(str(proc["exe"]), "UnknownError")
        if user and cached is None:
            cache_rows.append(
                {
                    "path": str(proc["exe"]),
                    "size": int(info["size"]),
                    "mtime_ns": int(info["mtime_ns"]),
                    "status": status,
                }
            )
        unsigned = user and status != "Valid"
        if not temp and not unsigned:
            new_seen.append((int(proc["pid"]), str(proc["created"])))
            continue
        if temp and unsigned:
            rule = "temp-or-downloads+unsigned-user"
            severity = "high"
        elif temp:
            rule = "temp-or-downloads"
            severity = "medium"
        else:
            rule = "unsigned-user"
            severity = "medium"
        name = Path(str(proc["exe"]).replace("\\", "/")).name or "process"
        findings.append(
            {
                "pid": int(proc["pid"]),
                "ppid": int(proc.get("ppid") or 0),
                "exe": str(proc["exe"]),
                "created": str(proc["created"]),
                "sha256": str(info.get("sha256") or "skipped"),
                "signature": status if user else "not-checked",
                "rule": rule,
                "severity": severity,
                "title": f"process {rule}: {name}"[:160],
            }
        )
        new_seen.append((int(proc["pid"]), str(proc["created"])))
    return findings, new_seen, cache_rows


def evidence_for(found: dict) -> str:
    return (
        f"pid: {found['pid']} | exe: {found['exe']} | created: {found['created']} | "
        f"sha256: {found['sha256']} | signature: {found['signature']} | "
        f"rule: {found['rule']} | path: {found['exe']} | ppid: {found['ppid']}"
    )


def load_seen(conn) -> set[tuple[int, str]]:
    rows = conn.execute("SELECT pid, created FROM process_seen").fetchall()
    return {(int(row["pid"]), str(row["created"])) for row in rows}


def store_seen(conn, keys: list[tuple[int, str]]) -> None:
    from wraith.db import immediate

    if not keys:
        return
    with immediate(conn):
        conn.executemany(
            "INSERT OR IGNORE INTO process_seen (pid, created) VALUES (?, ?)",
            keys,
        )


def load_cache(conn, keys: list[tuple[str, int, int]]) -> dict[tuple[str, int, int], str]:
    found = {}
    for path, size, mtime_ns in keys:
        row = conn.execute(
            """
            SELECT status FROM signature_cache
            WHERE path = ? AND size = ? AND mtime_ns = ?
            """,
            (path, int(size), int(mtime_ns)),
        ).fetchone()
        if row is not None:
            found[(path, int(size), int(mtime_ns))] = str(row["status"])
    return found


def store_cache(conn, rows: list[dict]) -> None:
    from wraith.db import immediate

    if not rows:
        return
    now = utc_now()
    with immediate(conn):
        conn.executemany(
            """
            INSERT OR REPLACE INTO signature_cache
                (path, size, mtime_ns, status, checked_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (row["path"], int(row["size"]), int(row["mtime_ns"]), row["status"], now)
                for row in rows
            ],
        )


def query_signatures(paths: list[str], *, runner=None) -> dict[str, str]:
    if not paths:
        return {}
    if runner is None:
        runner = run_argv
    code, out, _err = runner(signature_command(paths))
    if code != 0 or not out.strip():
        return {path: "UnknownError" for path in paths}
    return parse_signature_json(out, paths)


def parse_signature_json(text: str, paths: list[str]) -> dict[str, str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {path: "UnknownError" for path in paths}
    if isinstance(data, dict):
        data = [data]
    found = {path: "UnknownError" for path in paths}
    by_norm = {_norm(path): path for path in paths}
    if not isinstance(data, list):
        return found
    for row in data:
        if not isinstance(row, dict):
            continue
        raw = str(row.get("Path") or "")
        status = str(row.get("Status") or "UnknownError")
        key = by_norm.get(_norm(raw))
        if key is not None:
            found[key] = status
    return found


def _env(env: dict[str, str] | None) -> dict[str, str]:
    if env is None:
        return {str(key): str(value) for key, value in os.environ.items()}
    return env


def _expand(path: str, env: dict[str, str]) -> str:
    text = path
    for key, value in env.items():
        text = text.replace(f"%{key}%", value)
        text = text.replace(f"%{key.casefold()}%", value)
    return text


def _path_allowed(path: str, allow: dict, env: dict[str, str]) -> bool:
    return allowlisted(path, "", allow, env)


def _norm(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").casefold()
