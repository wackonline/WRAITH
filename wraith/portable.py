"""A self-contained folder: code, config, data, and launchers.

The marker file ``.wraith-portable`` contains a relative data path (``data``).
Launchers set ``WRAITH_HOME`` from their own directory, so moving the folder
to another drive letter does not point the data directory at the old drive.
``WRAITH_HOME`` and ``--home``, when set, still win over the marker.

The copy includes ``secrets/vault.bin`` byte for byte. The passphrase is not
read and is not written into the folder.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import sys
from pathlib import Path

from wraith.db.connection import DB_FILENAME
from wraith.errors import WraithError
from wraith.vaulttext import VAULT_FILENAME

MARKER_FILENAME = ".wraith-portable"
DATA_DIRNAME = "data"
PYTHON_PATH_FILENAME = "python.path"

_SKIP_DIRS = frozenset(
    {".git", ".venv", "__pycache__", ".pytest_cache", "dist", "build", ".wraith"}
)
_PROJECT_FILES = ("pyproject.toml", "README.md", "ARCHITECTURE.md")
_PROJECT_DIRS = ("docs", "tests")

CMD_LAUNCHER = """\
@echo off
setlocal
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\\" set "ROOT=%ROOT:~0,-1%"
set "PYTHONPATH=%ROOT%"
if "%WRAITH_HOME%"=="" set "WRAITH_HOME=%ROOT%\\data"
if exist "%ROOT%\\python.path" set /p WRAITH_PYTHON=<"%ROOT%\\python.path"
if defined WRAITH_PYTHON if exist "%WRAITH_PYTHON%" (
  "%WRAITH_PYTHON%" -m wraith %*
  exit /b %ERRORLEVEL%
)
where py >nul 2>&1
if %ERRORLEVEL%==0 (
  py -3 -m wraith %*
  exit /b %ERRORLEVEL%
)
python -m wraith %*
exit /b %ERRORLEVEL%
"""

PS1_LAUNCHER = """\
$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$env:PYTHONPATH = $Root
if (-not $env:WRAITH_HOME) {
    $env:WRAITH_HOME = Join-Path $Root "data"
}
$Python = $null
$PythonFile = Join-Path $Root "python.path"
if (Test-Path -LiteralPath $PythonFile) {
    $Candidate = (Get-Content -LiteralPath $PythonFile -TotalCount 1).Trim()
    if ($Candidate -and (Test-Path -LiteralPath $Candidate)) {
        $Python = $Candidate
    }
}
if (-not $Python) {
    $Py = Get-Command py -ErrorAction SilentlyContinue
    if ($Py) {
        & py -3 -m wraith @args
        exit $LASTEXITCODE
    }
    $Python = "python"
}
& $Python -m wraith @args
exit $LASTEXITCODE
"""


def package_dir() -> Path:
    return Path(__file__).resolve().parent


def install_root() -> Path:
    return package_dir().parent


def portable_root() -> Path | None:
    """The folder that contains the marker, or None when this install is not portable."""
    root = install_root()
    if (root / MARKER_FILENAME).is_file():
        return root
    return None


def _relative_data(text: str) -> Path:
    raw = text.strip() or DATA_DIRNAME
    path = Path(raw)
    if (
        path.is_absolute()
        or path.drive
        or raw.startswith(("/", "\\"))
        or ":" in raw
        or any(part == ".." for part in path.parts)
    ):
        raise WraithError(
            "portable marker must be a relative path inside the folder, such as data"
        )
    return path


def data_dir_from_marker(root: Path) -> Path:
    marker = root / MARKER_FILENAME
    try:
        text = marker.read_text(encoding="utf-8")
    except OSError as exc:
        raise WraithError("cannot read the portable marker") from exc
    return (root / _relative_data(text)).resolve()


def marker_data_dir() -> Path | None:
    root = portable_root()
    if root is None:
        return None
    return data_dir_from_marker(root)


def _chmod_dir(path: Path) -> None:
    if os.name != "posix":
        return
    try:
        os.chmod(path, 0o700)
    except OSError:
        return


def _chmod_file(path: Path) -> None:
    if os.name != "posix" or not path.exists():
        return
    try:
        os.chmod(path, 0o600)
    except OSError:
        return


def _snapshot(conn: sqlite3.Connection, destination: Path) -> None:
    clone = sqlite3.connect(destination)
    try:
        conn.backup(clone)
    finally:
        clone.close()


def _copy_tree(src: Path, dst: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [
            name
            for name in dirnames
            if name not in _SKIP_DIRS and not name.endswith(".egg-info")
        ]
        current = Path(dirpath)
        relative = current.relative_to(src)
        target = dst / relative
        target.mkdir(parents=True, exist_ok=True)
        for name in filenames:
            if name.endswith((".pyc", ".pyo")):
                continue
            file_path = current / name
            if file_path.is_symlink():
                continue
            shutil.copy2(file_path, target / name)


def _copy_install(root: Path, destination: Path) -> None:
    package = root / "wraith"
    if not (package / "__init__.py").is_file():
        package = package_dir()
    _copy_tree(package, destination / "wraith")
    for name in _PROJECT_FILES:
        src = root / name
        if src.is_file() and not src.is_symlink():
            shutil.copy2(src, destination / name)
    for name in _PROJECT_DIRS:
        src = root / name
        if src.is_dir() and not src.is_symlink():
            _copy_tree(src, destination / name)


def _copy_data(home: Path, data: Path, conn: sqlite3.Connection) -> None:
    data.mkdir(parents=True)
    _chmod_dir(data)
    config = home / "config.json"
    shutil.copy2(config, data / "config.json")
    _chmod_file(data / "config.json")
    _snapshot(conn, data / DB_FILENAME)
    _chmod_file(data / DB_FILENAME)
    logs = home / "logs"
    if logs.is_dir():
        target_logs = data / "logs"
        target_logs.mkdir()
        _chmod_dir(target_logs)
        for path in sorted(logs.iterdir(), key=lambda item: item.name):
            if (
                path.is_file()
                and not path.is_symlink()
                and path.name.startswith("wraith.log")
            ):
                shutil.copy2(path, target_logs / path.name)
                _chmod_file(target_logs / path.name)
    secrets = home / "secrets"
    target_secrets = data / "secrets"
    target_secrets.mkdir()
    _chmod_dir(target_secrets)
    for name in ("README.txt", VAULT_FILENAME):
        src = secrets / name
        if src.is_file() and not src.is_symlink():
            shutil.copy2(src, target_secrets / name)
            _chmod_file(target_secrets / name)


def _outside(home: Path, destination: Path, root: Path) -> None:
    if destination == home or home in destination.parents or destination in home.parents:
        raise WraithError(
            "destination must be outside the data directory. Nothing was copied."
        )
    if destination == root or root in destination.parents:
        raise WraithError(
            "destination must be outside the install folder. Nothing was copied."
        )


def make_portable(
    *, home: Path, conn: sqlite3.Connection, destination: Path
) -> dict[str, str]:
    """Copy this install and its data directory into ``destination``."""
    home = home.expanduser().resolve()
    destination = destination.expanduser().resolve()
    root = install_root()
    if destination.exists() and not destination.is_dir():
        raise WraithError("destination is a file, not a directory. Nothing was copied.")
    if destination.exists() and any(destination.iterdir()):
        raise WraithError("destination is not empty. Nothing was copied.")
    _outside(home, destination, root)
    destination.mkdir(parents=True, exist_ok=True)
    try:
        _copy_install(root, destination)
        data = destination / DATA_DIRNAME
        _copy_data(home, data, conn)
        (destination / MARKER_FILENAME).write_text(DATA_DIRNAME + "\n", encoding="utf-8")
        (destination / "wraith.cmd").write_text(
            CMD_LAUNCHER, encoding="utf-8", newline="\r\n"
        )
        (destination / "wraith.ps1").write_text(
            PS1_LAUNCHER, encoding="utf-8", newline="\r\n"
        )
        python = sys.executable
        if python:
            (destination / PYTHON_PATH_FILENAME).write_text(
                python + "\n", encoding="utf-8"
            )
    except WraithError:
        shutil.rmtree(destination, ignore_errors=True)
        raise
    except OSError as exc:
        shutil.rmtree(destination, ignore_errors=True)
        raise WraithError(
            "portable copy failed. Nothing was left in the destination."
        ) from exc
    return {"destination": str(destination), "data_dir": DATA_DIRNAME}
