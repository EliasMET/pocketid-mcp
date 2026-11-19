"""Werkzeug-Register: jede Funktion meldet Bereich, Art und Standard-Stufe an."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

FREI = "frei"
RUECKFRAGE = "rueckfrage"
FREIGABE = "freigabe"
AUS = "aus"
STAGES = (FREI, RUECKFRAGE, FREIGABE, AUS)
STAGE_LABELS = {FREI: "frei", RUECKFRAGE: "Rückfrage", FREIGABE: "Freigabe", AUS: "aus"}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    area: str
    read_only: bool
    default_stage: str
    fn: Callable[..., Any]
    fixed: bool = False  # Stufe nicht änderbar (z. B. freigabe_status)
    target: str | None = None  # Argument, dessen aktueller Stand auf der Freigabe-Seite gezeigt wird


SPECS: dict[str, ToolSpec] = {}


def spec(area: str, *, read_only: bool, stage: str, fixed: bool = False, target: str | None = None):
    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        SPECS[fn.__name__] = ToolSpec(fn.__name__, area, read_only, stage, fn, fixed, target)
        return fn

    return deco


def load_all() -> dict[str, ToolSpec]:
    from . import clients, groups, users, status  # noqa: F401  (registrieren sich beim Import)

    return SPECS
