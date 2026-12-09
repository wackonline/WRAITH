"""A refusal changes nothing. The runner records it in the audit log."""

from __future__ import annotations

from wraith.errors import WraithError


class ActionRefused(WraithError):
    def __init__(self, message: str, *, result: str = "refused") -> None:
        super().__init__(message)
        self.result = result


class AdminRequired(ActionRefused):
    def __init__(self, message: str) -> None:
        super().__init__(message, result="needs_admin")
