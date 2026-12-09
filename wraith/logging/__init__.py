"""Size-capped rotating logs. Records are redacted before they hit disk."""

from __future__ import annotations

import logging
import logging.handlers
import os
from pathlib import Path

from wraith.config import Config
from wraith.redact import redact


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


class PrivateRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """Rotating handler that keeps the log file owner-readable on POSIX."""

    def _open(self):
        stream = super()._open()
        if os.name == "posix":
            try:
                os.chmod(self.baseFilename, 0o600)
            except OSError:
                pass
        return stream


def log_path(home: Path) -> Path:
    return home / "logs" / "wraith.log"


def get_logger() -> logging.Logger:
    logger = logging.getLogger("wraith")
    logger.propagate = False
    return logger


def setup_logging(home: Path, cfg: Config) -> logging.Logger:
    logger = get_logger()
    logger.setLevel(cfg.log_level)
    logger.propagate = False
    path = log_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    handler = PrivateRotatingFileHandler(
        path,
        maxBytes=cfg.log_max_bytes,
        backupCount=cfg.log_backup_count,
        encoding="utf-8",
    )
    handler.setFormatter(
        RedactingFormatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%S")
    )
    logger.addHandler(handler)
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return logger


def close_logging() -> None:
    logger = get_logger()
    for handler in list(logger.handlers):
        handler.flush()
        logger.removeHandler(handler)
        handler.close()
