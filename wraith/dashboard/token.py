"""Per-launch token. A request without it is rejected.

The token is compared in constant time. It is not written to the log.
"""

from __future__ import annotations

import hmac
import secrets


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_ok(offered: str, expected: str) -> bool:
    if not offered or not expected:
        return False
    if not isinstance(offered, str) or not isinstance(expected, str):
        return False
    return hmac.compare_digest(offered, expected)
