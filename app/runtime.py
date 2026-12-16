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
            data = await self.api.list_all("/admin/user-groups")
            self._groups_cache = (time.time(), data)
        return data

    def invalidate_groups(self) -> None:
        self._groups_cache = (0.0, [])

    async def resolve_group_ids(self, names_or_ids: list[str]) -> list[str]:
        """Nimmt technische Gruppennamen oder IDs (keine Anzeigenamen) und liefert IDs."""
        out: list[str] = []
        for item in names_or_ids:
            for fresh in (False, True):
                matches = [g for g in await self.groups(fresh=fresh) if item in (g["id"], g["name"])]
                if matches:
                    break
            if not matches:
                raise ValueError(f"Gruppe '{item}' gibt es nicht (technischen Namen oder ID angeben)")
            if len({g["id"] for g in matches}) > 1:
                raise ValueError(f"Gruppe '{item}' ist nicht eindeutig – ID angeben")
            out.append(matches[0]["id"])
        return out

    async def protected_group_ids(self) -> set[str]:
        groups = await self.groups()
        return {g["id"] for g in groups if g["name"] in self.cfg.protected_groups}

    async def resolve_user_id(self, name_or_id: str) -> str:
        """Nimmt Benutzer-ID oder exakten Benutzernamen und liefert die ID."""
        from .pocketid import PocketIDError, q

        try:
            user = await self.api.get(f"/admin/users/{q(name_or_id)}")
            if isinstance(user, dict) and user.get("id") == name_or_id:
                return user["id"]
        except PocketIDError as exc:
            if exc.status not in (400, 404):
                raise
        users = await self.api.list_all("/admin/users", search=name_or_id)
        for u in users:
            if name_or_id in (u["id"], u["username"]):
                return u["id"]
        raise ValueError(f"Benutzer '{name_or_id}' gibt es nicht")

    async def protected_user_ids(self, caller_sub: str) -> set[str]:
        """Eigenes Konto plus PIDMCP_PROTECTED_USERS (IDs oder Namen). Nicht auflösbar = Fehler (fail closed)."""
        ids = {caller_sub} if caller_sub else set()
        for name in self.cfg.protected_users:
            try:
                ids.add(await self.resolve_user_id(name))
            except ValueError:
                from .policy import Forbidden

                raise Forbidden(
                    f"Geschütztes Konto '{name}' nicht auffindbar – PIDMCP_PROTECTED_USERS prüfen (am besten IDs)"
                ) from None
        return ids


R: Runtime | None = None


def rt() -> Runtime:
    if R is None:
        raise RuntimeError("Runtime nicht initialisiert")
    return R
