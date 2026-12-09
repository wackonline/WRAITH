"""Harmless decoy files. The text has no passwords, keys, or other secrets."""

from __future__ import annotations

import hashlib
from pathlib import Path

from wraith.db import immediate
from wraith.errors import WraithError
from wraith.redact import looks_like_secret
from wraith.timeutil import utc_now

DECOY_TEXT = (
    "This file is a WRAITH decoy.\n"
    "It has no passwords, keys, or other secrets.\n"
    "A change to this file is recorded as a finding.\n"
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _stat(path: Path) -> tuple[str, int, int]:
    info = path.stat()
    return _sha256(path), int(info.st_size), int(getattr(info, "st_mtime_ns", int(info.st_mtime)))


def add_decoy(conn, path: Path) -> dict[str, str | int]:
    target = path.expanduser()
    text = str(target)
    if "|" in text or any(ord(ch) < 32 for ch in text) or len(text) > 1000:
        raise WraithError("that path cannot be stored. Nothing was written.")
    if looks_like_secret(text):
        raise WraithError("that path looks like a secret. Nothing was written.")
    if target.exists():
        raise WraithError("that path already exists. Nothing was written.")
    if not target.parent.is_dir():
        raise WraithError("the folder for that path does not exist. Nothing was written.")
    target.write_text(DECOY_TEXT, encoding="utf-8")
    try:
        digest, size, mtime_ns = _stat(target)
        with immediate(conn):
            conn.execute(
                """
                INSERT INTO decoys (path, sha256, size, mtime_ns, created_at, last_seen)
                VALUES (?, ?, ?, ?, ?, '')
                """,
                (str(target), digest, size, mtime_ns, utc_now()),
            )
    except Exception:
        target.unlink(missing_ok=True)
        raise
    return {"path": str(target), "sha256": digest, "size": size, "mtime_ns": mtime_ns}


def remove_decoy(conn, path: Path) -> str:
    target = path.expanduser()
    row = conn.execute(
        """
        SELECT id, sha256 FROM decoys
        WHERE path = ? AND removed_at IS NULL
        """,
        (str(target),),
    ).fetchone()
    if row is None:
        raise WraithError("that decoy is not in the list. Nothing was deleted.")
    if target.is_file():
        if _sha256(target) != row["sha256"]:
            raise WraithError(
                "the file no longer matches the decoy. Nothing was deleted."
            )
        target.unlink()
    with immediate(conn):
        conn.execute(
            "UPDATE decoys SET removed_at = ? WHERE id = ?",
            (utc_now(), int(row["id"])),
        )
    return str(target)


def list_decoys(conn, *, include_removed: bool = False) -> list[dict]:
    if include_removed:
        rows = conn.execute("SELECT * FROM decoys ORDER BY id").fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM decoys WHERE removed_at IS NULL ORDER BY id"
        ).fetchall()
    return [
        {
            "id": int(row["id"]),
            "path": row["path"],
            "sha256": row["sha256"],
            "size": int(row["size"]),
            "mtime_ns": int(row["mtime_ns"]),
            "removed_at": row["removed_at"] or "",
            "last_seen": row["last_seen"] or "",
        }
        for row in rows
    ]


def observe_decoy(path: str) -> str:
    """Fingerprint of the file now, or ``missing`` when the path is gone."""
    target = Path(path)
    if not target.is_file():
        return "missing"
    digest, size, mtime_ns = _stat(target)
    return f"{digest}:{size}:{mtime_ns}"


def original_fingerprint(row: dict) -> str:
    return f"{row['sha256']}:{row['size']}:{row['mtime_ns']}"


def mark_decoy_seen(conn, decoy_id: int, fingerprint: str) -> None:
    with immediate(conn):
        conn.execute(
            "UPDATE decoys SET last_seen = ? WHERE id = ?",
            (fingerprint, int(decoy_id)),
        )
