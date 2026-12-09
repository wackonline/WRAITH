"""Read a passphrase from the terminal. It is not logged."""

from __future__ import annotations

import getpass
import os

from wraith.errors import WraithError

MIN_PASSPHRASE_LENGTH = 12


def _read_fd(fd_text: str, lines: int) -> list[str]:
    try:
        descriptor = int(fd_text)
    except ValueError as exc:
        raise WraithError("WRAITH_PASSPHRASE_FD is not a file descriptor") from exc
    data = b""
    try:
        while data.count(b"\n") < lines:
            piece = os.read(descriptor, 4096)
            if not piece:
                break
            data += piece
            if len(data) > 16384:
                break
    except OSError as exc:
        raise WraithError("could not read the passphrase file descriptor") from exc
    parts = data.split(b"\n")
    collected: list[str] = []
    for part in parts[:lines]:
        try:
            collected.append(part.decode("utf-8"))
        except UnicodeError as exc:
            raise WraithError("input is not valid text. Nothing was stored.") from exc
    while len(collected) < lines:
        collected.append("")
    return collected


def check_new_passphrase(passphrase: str) -> str:
    """Refuse a passphrase that is being chosen, not one used to unlock."""
    if not isinstance(passphrase, str) or passphrase == "" or "\x00" in passphrase:
        raise WraithError("passphrase is empty. Nothing was stored.")
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise WraithError(
            "passphrase must be at least 12 characters. Nothing was stored."
        )
    return passphrase


def read_passphrase(
    prompt: str = "Passphrase (typing is hidden): ", *, confirm: bool = False
) -> str:
    """Prompt for a passphrase. An empty passphrase is refused.

    ``confirm=True`` asks twice and requires at least 12 characters. That is
    for choosing a passphrase. Unlocking an existing vault uses one prompt
    and does not apply the length rule.

    WRAITH_PASSPHRASE_FD, when set, reads the line or lines from that
    descriptor instead of the terminal. The value is not written to the log.
    """
    fd_text = os.environ.get("WRAITH_PASSPHRASE_FD", "").strip()
    if fd_text:
        needed = 2 if confirm else 1
        entered = _read_fd(fd_text, needed)
        first = entered[0]
        if confirm and entered[1] != first:
            raise WraithError("passphrases did not match. Nothing was stored.")
    else:
        first = getpass.getpass(prompt)
        if confirm:
            second = getpass.getpass("Repeat passphrase (typing is hidden): ")
            if first != second:
                raise WraithError("passphrases did not match. Nothing was stored.")
    if confirm:
        return check_new_passphrase(first)
    if first == "" or "\x00" in first:
        raise WraithError("passphrase is empty. Nothing was stored.")
    return first


def read_secret_value() -> str:
    """Prompt for a secret value without echoing it. The value is not logged."""
    fd_text = os.environ.get("WRAITH_SECRET_FD", "").strip()
    if fd_text:
        value = _read_fd(fd_text, 1)[0]
    else:
        value = getpass.getpass("Secret value: ")
    if value == "" or "\x00" in value:
        raise WraithError("secret value is empty. Nothing was stored.")
    return value
