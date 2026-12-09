"""Module contract. A module declares its name, what it does, and what it needs."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol

from wraith.core.permissions import check_permission
from wraith.errors import WraithError


class ModuleContext(Protocol):
    """What a module is allowed to see. Methods enforce granted permissions."""

    granted: frozenset[str]

    def require(self, permission: str) -> None: ...

    def data_dir(self) -> Path: ...

    def log(self, message: str) -> None: ...

    def record_finding(
        self,
        *,
        title: str,
        summary: str,
        severity: str,
        evidence: str,
        source_module: str,
    ) -> int: ...

    def baseline(self, check_name: str) -> tuple[bool, dict[str, str]]: ...

    def save_baseline(self, check_name: str, items: dict[str, str]) -> None: ...

    def monitor_paths(self) -> tuple[str, ...]: ...

    def monitor_home(self) -> Path: ...

    def decoy_records(self) -> list[dict]: ...

    def remember_decoy(self, decoy_id: int, fingerprint: str) -> None: ...

    def process_allow(self) -> dict: ...

    def process_env(self) -> dict[str, str]: ...

    def process_db(self): ...

    def connection_allow(self) -> dict: ...

    def connection_block(self) -> tuple[str, ...]: ...

    def connection_db(self): ...

    def integrity_db(self): ...

    def integrity_every(self) -> int: ...


@dataclass(frozen=True)
class ModuleResult:
    ok: bool
    summary: str
    data: dict[str, str]


ModuleRun = Callable[[ModuleContext], ModuleResult]


@dataclass(frozen=True)
class WraithModule:
    name: str
    description: str
    required_permissions: frozenset[str]
    run: ModuleRun
    is_monitor_check: bool = False

    def __post_init__(self) -> None:
        if not self.description.strip():
            raise WraithError(f"module {self.name} needs a description")
        if not self.required_permissions:
            raise WraithError(
                f"module {self.name} must declare at least one permission"
            )
        for permission in self.required_permissions:
            check_permission(permission)
