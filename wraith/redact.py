"""Redact secrets from text that is about to be logged or recorded.

The helper is deliberately pattern-based. It does not try to detect every
secret in the world. It catches common key and token shapes so a mistake
does not land in a log file in the clear.
"""

from __future__ import annotations

import re

_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_BEARER = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{6,}")
_PREFIXED = re.compile(
    r"\b(?:github_pat_[A-Za-z0-9_]{8,}|ghp_[A-Za-z0-9]{8,}|gho_[A-Za-z0-9]{8,}|"
    r"sk-[A-Za-z0-9_\-]{8,}|xox[baprs]-[A-Za-z0-9_\-]{8,})\b"
)
_AWS_ACCESS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?key|private[_-]?key|token|secret|"
    r"password|passwd|pwd)\b(\s*[:=]\s*['\"]?)([^\s'\",}]+)"
)

# Exact config keys that must never appear. "secrets" (the section) is allowed.
FORBIDDEN_CONFIG_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "access_key",
        "authorization",
        "credential",
        "credentials",
    }
)


def redact(text: str) -> str:
    """Return text with secret-shaped substrings replaced."""
    if not text:
        return text
    scrubbed = _PEM.sub("[REDACTED PRIVATE KEY]", text)
    scrubbed = _BEARER.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _PREFIXED.sub("[REDACTED]", scrubbed)
    scrubbed = _AWS_ACCESS_KEY.sub("[REDACTED]", scrubbed)
    scrubbed = _ASSIGNMENT.sub(r"\1\2[REDACTED]", scrubbed)
    return scrubbed


def looks_like_secret(text: str) -> bool:
    """True when redact would change the text."""
    return redact(text) != text
