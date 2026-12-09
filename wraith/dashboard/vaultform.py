"""Check a passphrase typed into the dashboard before it reaches the vault.

The passphrase is returned to the caller and is not logged here.
"""

from __future__ import annotations

from wraith.errors import WraithError
from wraith.passphrase import check_new_passphrase

_MAX_LENGTH = 1024


def validate_passphrase(password: str, confirm: str, *, creating: bool) -> str:
    """Require a match. A new vault also requires 12 characters.

    Unlocking an existing vault does not apply the length rule, matching the
    CLI. An empty value is still refused.
    """
    if not isinstance(password, str) or not isinstance(confirm, str):
        raise WraithError("passphrase is empty. Nothing was stored.")
    if len(password) > _MAX_LENGTH or len(confirm) > _MAX_LENGTH:
        raise WraithError("passphrase is too long. Nothing was stored.")
    if password != confirm:
        raise WraithError("passphrases did not match. Nothing was stored.")
    if creating:
        return check_new_passphrase(password)
    if password == "" or "\x00" in password:
        raise WraithError("passphrase is empty. Nothing was stored.")
    return password
