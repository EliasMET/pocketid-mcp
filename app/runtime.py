"""Gemeinsamer Laufzeitzustand (wird in main.build_app gesetzt)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import Config
    from .pocketid import PocketID
    from .store import Store


@dataclass
class Runtime:
    cfg: "Config"
    api: "PocketID"
    store: "Store"
    _groups_cache: tuple[float, list[dict]] = field(default=(0.0, []))

    async def groups(self, fresh: bool = False) -> list[dict]:
        ts, data = self._groups_cache
        if fresh or time.time() - ts > 60:
            data = await self.api.list_all("/user-groups")
            self._groups_cache = (time.time(), data)
        return data

    def invalidate_groups(self) -> None:
        self._groups_cache = (0.0, [])

    async def resolve_group_ids(self, names_or_ids: list[str]) -> list[str]:
        """Nimmt Gruppennamen, Anzeigenamen oder IDs und liefert IDs."""
        groups = await self.groups()
        out: list[str] = []
        for item in names_or_ids:
            match = next(
                (g for g in groups if item in (g["id"], g["name"], g.get("friendlyName"))),
                None,
            )
            if match is None:
                groups = await self.groups(fresh=True)
                match = next(
                    (g for g in groups if item in (g["id"], g["name"], g.get("friendlyName"))),
                    None,
                )
            if match is None:
                raise ValueError(f"Gruppe '{item}' gibt es nicht")
            out.append(match["id"])
        return out

    async def protected_group_ids(self) -> set[str]:
        groups = await self.groups()
        return {g["id"] for g in groups if g["name"] in self.cfg.protected_groups}

    async def resolve_user_id(self, name_or_id: str) -> str:
        users = await self.api.list_all("/users", search=name_or_id)
        for u in users:
            if name_or_id in (u["id"], u["username"]):
                return u["id"]
        raise ValueError(f"Benutzer '{name_or_id}' gibt es nicht")

    async def protected_user_ids(self, caller_sub: str) -> set[str]:
        ids = {caller_sub} if caller_sub else set()
        for name in self.cfg.protected_users:
            try:
                ids.add(await self.resolve_user_id(name))
            except ValueError:
                pass
        return ids


R: Runtime | None = None


def rt() -> Runtime:
    if R is None:
        raise RuntimeError("Runtime nicht initialisiert")
    return R
