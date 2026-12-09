"""One read-only observation of a check."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Snapshot:
    items: dict[str, str]
    details: dict[str, str]
    errors: tuple[str, ...]
    retain: tuple[str, ...]
