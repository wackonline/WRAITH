"""The actions grant. Running this module does not move a file."""

from __future__ import annotations

from wraith.actions.registry import holdfile_spec
from wraith.modules.base import ModuleContext, ModuleResult, WraithModule


def _run(ctx: ModuleContext) -> ModuleResult:
    ctx.require("action:holdfile")
    spec = holdfile_spec()
    return ModuleResult(
        ok=True,
        summary="holdfile is granted. It moves a file only after you confirm in the window.",
        data={"needs_admin": "no" if not spec.needs_admin else "yes"},
    )


ACTIONS = WraithModule(
    name="actions",
    description="Hold a flagged file after you confirm. It does not run by itself.",
    required_permissions=frozenset({"action:holdfile"}),
    run=_run,
)
