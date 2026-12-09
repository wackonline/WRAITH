"""Integrity of this installation. Read only: it reports changes and changes nothing else.

The HMAC key stays in the WRAITH home. It is not written to the audit log,
a finding, or the process log.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from wraith.db import immediate
from wraith.db.audit import append_event, verify_chain, verify_chain_from
from wraith.errors import WraithError
from wraith.timeutil import utc_now

MANIFEST_NAME = "integrity-manifest.json"
KEY_NAME = "integrity.key"
_STAMP = "%Y-%m-%dT%H:%M:%SZ"
_FULL_AUDIT = timedelta(days=1)
_HOUR = 3600


def package_root() -> Path:
    """The installed ``wraith`` package directory."""
    return Path(__file__).resolve().parents[1]


def clock() -> datetime:
    return datetime.now(timezone.utc)


def default_every_cycles(interval_seconds: int) -> int:
    """How many monitor cycles make about one hour."""
    interval = max(1, int(interval_seconds))
    return max(1, _HOUR // interval)


def key_path(home: Path) -> Path:
    return home / KEY_NAME


def manifest_path(home: Path) -> Path:
    return home / MANIFEST_NAME


def build_manifest(
    home: Path,
    *,
    package: Path | None = None,
    after_upgrade: bool = False,
    conn: sqlite3.Connection | None = None,
) -> dict:
    """Record package files, config, and the policy. Reuses the existing key."""
    root = package if package is not None else package_root()
    config = home / "config.json"
    if not config.is_file():
        raise WraithError("config.json is missing. Run wraith init. Nothing was signed.")
    files = _collect(home, root)
    key = _load_or_create_key(home)
    reason = "after-upgrade" if after_upgrade else "build"
    body = {
        "version": 1,
        "built_at": utc_now(),
        "reason": reason,
        "files": files,
    }
    body["hmac"] = _sign(key, body)
    _write_private(manifest_path(home), json.dumps(body, indent=2, sort_keys=True).encode("utf-8"))
    note = "rebuilt after pip install -e ." if after_upgrade else "manifest built"
    if conn is not None:
        append_event(
            conn,
            actor="owner",
            action="integrity.build",
            target=reason,
            detail=json.dumps(
                {"reason": reason, "note": note, "files": len(files)},
                sort_keys=True,
            ),
        )
    return {"files": len(files), "reason": reason, "path": str(manifest_path(home))}


def verify_manifest(home: Path, *, package: Path | None = None) -> dict:
    """Compare current files with the signed manifest. Does not change them."""
    root = package if package is not None else package_root()
    key_file = key_path(home)
    manifest_file = manifest_path(home)
    if not key_file.is_file() or not manifest_file.is_file():
        return {
            "ok": False,
            "missing_manifest": True,
            "signature_ok": False,
            "changed": [],
            "missing": [],
            "new": [],
            "message": "integrity manifest is missing. Run: wraith integrity build",
        }
    try:
        key = key_file.read_bytes()
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WraithError("integrity manifest could not be read") from exc
    if not isinstance(manifest, dict) or not _signature_ok(key, manifest):
        return {
            "ok": False,
            "missing_manifest": False,
            "signature_ok": False,
            "changed": [],
            "missing": [],
            "new": [],
            "message": "integrity manifest signature does not match. The manifest was not used.",
        }
    recorded = manifest.get("files")
    if not isinstance(recorded, dict):
        return {
            "ok": False,
            "missing_manifest": False,
            "signature_ok": False,
            "changed": [],
            "missing": [],
            "new": [],
            "message": "integrity manifest signature does not match. The manifest was not used.",
        }
    current = _collect(home, root)
    changed, missing, new = _diff(recorded, current)
    ok = not changed and not missing and not new
    if ok:
        message = "integrity: matches the manifest"
    else:
        message = _format_diff(changed, missing, new)
    return {
        "ok": ok,
        "missing_manifest": False,
        "signature_ok": True,
        "changed": changed,
        "missing": missing,
        "new": new,
        "message": message,
    }


def quick_check(conn: sqlite3.Connection) -> str:
    """Return the ``PRAGMA quick_check`` text. ``ok`` means the database is readable."""
    try:
        row = conn.execute("PRAGMA quick_check").fetchone()
    except sqlite3.Error as exc:
        return str(exc)
    if row is None:
        return "no result"
    return str(row[0])


def run_check(
    conn: sqlite3.Connection,
    *,
    home: Path,
    every_cycles: int,
    package: Path | None = None,
) -> dict:
    """One integrity pass. A skipped cycle records nothing and changes no files."""
    every = max(1, int(every_cycles))
    count = int(_state_get(conn, "cycle_count") or "0") + 1
    _state_set(conn, "cycle_count", str(count))
    if count % every != 0:
        summary = f"integrity check: waiting ({count} of every {every} cycles)"
        return {"ok": True, "summary": summary, "findings": [], "data": {"audit": "skipped"}}
    findings: list[dict] = []
    root = package if package is not None else package_root()
    report = verify_manifest(home, package=root)
    if report["missing_manifest"]:
        findings.append(
            _finding(
                "integrity manifest is missing",
                "medium",
                "hint: wraith integrity build",
                "the signed manifest is not in the WRAITH home",
            )
        )
    elif not report["signature_ok"]:
        findings.append(
            _finding(
                "integrity manifest signature does not match",
                "high",
                "change: signature",
                "the manifest HMAC does not match the key in the WRAITH home",
            )
        )
    else:
        for path in report["changed"]:
            findings.append(
                _finding(
                    "integrity file changed",
                    "high",
                    f"path: {path} | change: changed",
                    "a WRAITH file or the config no longer matches the manifest. "
                    "If this was an upgrade, run wraith integrity build --after-upgrade",
                )
            )
        for path in report["missing"]:
            findings.append(
                _finding(
                    "integrity file missing",
                    "high",
                    f"path: {path} | change: missing",
                    "a file in the manifest is no longer on disk",
                )
            )
        for path in report["new"]:
            findings.append(
                _finding(
                    "integrity file added",
                    "high",
                    f"path: {path} | change: added",
                    "a file is in the package and is not in the manifest",
                )
            )
    audit_mode, audit_ok, audit_detail = _audit(conn)
    if not audit_ok:
        findings.append(
            _finding(
                "integrity audit chain broken",
                "high",
                f"change: {audit_detail}"[:400],
                "the hash-chained audit log does not verify",
            )
        )
    database = quick_check(conn)
    if database != "ok":
        findings.append(
            _finding(
                "integrity database check failed",
                "high",
                f"result: {database}"[:400],
                "PRAGMA quick_check did not return ok",
            )
        )
    arm_ok, arm_detail = _arm_matches(conn)
    if not arm_ok:
        findings.append(
            _finding(
                "integrity arm state changed outside WRAITH",
                "high",
                arm_detail,
                "the defense state row does not match its audit entry",
            )
        )
    summary = (
        f"integrity check: {len(findings)} reported, audit {audit_mode}"
    )
    return {
        "ok": True,
        "summary": summary,
        "findings": findings,
        "data": {"audit": audit_mode, "reported": str(len(findings))},
    }


def _audit(conn: sqlite3.Connection) -> tuple[str, bool, str]:
    now = clock()
    last_text = _state_get(conn, "last_full_audit_at")
    full = True
    if last_text:
        try:
            last = datetime.strptime(last_text, _STAMP).replace(tzinfo=timezone.utc)
        except ValueError:
            last = None
        if last is not None and now - last < _FULL_AUDIT:
            full = False
    if full:
        valid, message, _head = verify_chain(conn)
        mode = "full"
        if valid:
            row = conn.execute("SELECT MAX(id) AS n FROM events").fetchone()
            last_id = 0 if row is None or row["n"] is None else int(row["n"])
            _state_set(conn, "last_verified_event_id", str(last_id))
        _state_set(conn, "last_full_audit_at", now.strftime(_STAMP))
        return mode, valid, message
    after = int(_state_get(conn, "last_verified_event_id") or "0")
    valid, message, _head, last_id = verify_chain_from(conn, after)
    if valid:
        _state_set(conn, "last_verified_event_id", str(last_id))
    return "incremental", valid, message


def _arm_matches(conn: sqlite3.Connection) -> tuple[bool, str]:
    try:
        row = conn.execute(
            """
            SELECT state, armed_until, reason
            FROM defense_state WHERE id = 1
            """
        ).fetchone()
    except sqlite3.Error:
        row = None
    try:
        event = conn.execute(
            """
            SELECT detail FROM events
            WHERE action = 'defense.state'
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()
    except sqlite3.Error:
        event = None
    if row is None and event is None:
        return True, ""
    if event is None:
        return False, "state: present | audit: missing"
    try:
        detail = json.loads(event["detail"] or "{}")
    except json.JSONDecodeError:
        return False, "state: present | audit: unreadable"
    if not isinstance(detail, dict):
        return False, "state: present | audit: unreadable"
    if row is None:
        if str(detail.get("new") or "") == "disarmed":
            return True, ""
        return False, "state: missing | audit: " + str(detail.get("new") or "")
    if str(detail.get("new") or "") != str(row["state"] or ""):
        return False, f"state: {row['state']} | audit: {detail.get('new') or ''}"
    if str(detail.get("until") or "") != str(row["armed_until"] or ""):
        return False, f"state: {row['state']} | audit: until"
    if str(detail.get("reason") or "") != str(row["reason"] or ""):
        return False, f"state: {row['state']} | audit: reason"
    return True, ""


def _collect(home: Path, package: Path) -> dict[str, dict]:
    files: dict[str, dict] = {}
    if package.is_dir():
        for path in sorted(package.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            relative = "package/" + path.relative_to(package).as_posix()
            files[relative] = _fingerprint(path)
    config = home / "config.json"
    if config.is_file() and not config.is_symlink():
        files["config.json"] = _fingerprint(config)
        files["policy"] = _policy_record(config)
    return files


def _policy_record(config: Path) -> dict:
    from wraith.config import load_config

    rules = load_config(config).defense_rules
    payload = json.dumps([dict(rule) for rule in rules], sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    stat = config.stat()
    return {
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size": len(payload),
        "mtime_ns": int(stat.st_mtime_ns),
    }


def _fingerprint(path: Path) -> dict:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    stat = path.stat()
    return {
        "sha256": digest.hexdigest(),
        "size": int(stat.st_size),
        "mtime_ns": int(stat.st_mtime_ns),
    }


def _diff(recorded: dict, current: dict) -> tuple[list[str], list[str], list[str]]:
    changed: list[str] = []
    missing: list[str] = []
    for name in sorted(recorded):
        if name not in current:
            missing.append(name)
            continue
        if not _same(recorded[name], current[name]):
            changed.append(name)
    new = sorted(name for name in current if name not in recorded)
    return changed, missing, new


def _same(left: object, right: object) -> bool:
    if not isinstance(left, dict) or not isinstance(right, dict):
        return False
    return (
        str(left.get("sha256")) == str(right.get("sha256"))
        and int(left.get("size") or -1) == int(right.get("size") or -2)
        and int(left.get("mtime_ns") or -1) == int(right.get("mtime_ns") or -2)
    )


def _format_diff(changed: list[str], missing: list[str], new: list[str]) -> str:
    lines = []
    for name in changed:
        lines.append(f"changed: {name}")
    for name in missing:
        lines.append(f"missing: {name}")
    for name in new:
        lines.append(f"new: {name}")
    return "\n".join(lines)


def _sign(key: bytes, body: dict) -> str:
    return hmac.new(key, _signed_bytes(body), hashlib.sha256).hexdigest()


def _signature_ok(key: bytes, manifest: dict) -> bool:
    given = manifest.get("hmac")
    if not isinstance(given, str) or not key:
        return False
    expected = _sign(key, manifest)
    return hmac.compare_digest(expected, given)


def _signed_bytes(body: dict) -> bytes:
    payload = {key: value for key, value in body.items() if key != "hmac"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _load_or_create_key(home: Path) -> bytes:
    path = key_path(home)
    if path.is_file():
        key = path.read_bytes()
        if len(key) < 32:
            raise WraithError("integrity key is unusable. Nothing was signed.")
        return key
    key = os.urandom(32)
    _write_private(path, key)
    return key


def _write_private(path: Path, data: bytes) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(data)
    if os.name == "posix":
        os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    if os.name == "posix":
        os.chmod(path, 0o600)


def _state_get(conn: sqlite3.Connection, name: str) -> str | None:
    row = conn.execute(
        "SELECT value FROM integrity_state WHERE name = ?",
        (name,),
    ).fetchone()
    if row is None:
        return None
    return str(row["value"])


def _state_set(conn: sqlite3.Connection, name: str, value: str) -> None:
    with immediate(conn):
        conn.execute(
            """
            INSERT INTO integrity_state (name, value)
            VALUES (?, ?)
            ON CONFLICT(name) DO UPDATE SET value = excluded.value
            """,
            (name, value),
        )


def _finding(title: str, severity: str, evidence: str, summary: str) -> dict:
    return {
        "title": title[:160],
        "severity": severity,
        "evidence": evidence[:400],
        "summary": summary[:300],
    }
