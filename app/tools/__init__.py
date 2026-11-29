"""Tool registry: every tool declares its area, whether it only reads, and its default stage."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

ALLOW = "allow"
CONFIRM = "confirm"
APPROVAL = "approval"
OFF = "off"
STAGES = (ALLOW, CONFIRM, APPROVAL, OFF)
STAGE_LABELS = {ALLOW: "Allow", CONFIRM: "Confirm", APPROVAL: "Approval", OFF: "Off"}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    area: str
    read_only: bool
    default_stage: str
    fn: Callable[..., Any]
    fixed: bool = False  # stage cannot be changed (e.g. approval_status)
    target: str | None = None  # argument whose current state is shown on the approval page


SPECS: dict[str, ToolSpec] = {}


def spec(area: str, *, read_only: bool, stage: str, fixed: bool = False, target: str | None = None):
    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        SPECS[fn.__name__] = ToolSpec(fn.__name__, area, read_only, stage, fn, fixed, target)
        return fn

    return deco


def load_all() -> dict[str, ToolSpec]:
    from . import clients, groups, users, status  # noqa: F401  (register on import)

    return SPECS
