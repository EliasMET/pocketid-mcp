"""Shared runtime state (set in main.build_mcp)."""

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
        """Takes technical group names or IDs (not display names) and returns IDs."""
        out: list[str] = []
        for item in names_or_ids:
            for fresh in (False, True):
                matches = [g for g in await self.groups(fresh=fresh) if item in (g["id"], g["name"])]
                if matches:
                    break
            if not matches:
                raise ValueError(f"Group '{item}' does not exist (use the technical name or ID)")
            if len({g["id"] for g in matches}) > 1:
                raise ValueError(f"Group '{item}' is ambiguous – use the ID")
            out.append(matches[0]["id"])
        return out

    async def protected_group_ids(self) -> set[str]:
        groups = await self.groups()
        return {g["id"] for g in groups if g["name"] in self.cfg.protected_groups}

    async def resolve_user_id(self, name_or_id: str) -> str:
        """Takes a user ID or exact username and returns the ID."""
        from .pocketid import PocketIDError, q

        try:
            user = await self.api.get(f"/users/{q(name_or_id)}")
            if isinstance(user, dict) and user.get("id") == name_or_id:
                return user["id"]
        except PocketIDError as exc:
            if exc.status not in (400, 404):
                raise
        users = await self.api.list_all("/users", search=name_or_id)
        for u in users:
            if name_or_id in (u["id"], u["username"]):
                return u["id"]
        raise ValueError(f"User '{name_or_id}' does not exist")

    async def protected_user_ids(self, caller_sub: str) -> set[str]:
        """Own account plus PIDMCP_PROTECTED_USERS (IDs or names). Unresolvable = error (fail closed)."""
        ids = {caller_sub} if caller_sub else set()
        for name in self.cfg.protected_users:
            try:
                ids.add(await self.resolve_user_id(name))
            except ValueError:
                from .policy import Forbidden

                raise Forbidden(
                    f"Protected account '{name}' not found – check PIDMCP_PROTECTED_USERS (IDs are best)"
                ) from None
        return ids


R: Runtime | None = None


def rt() -> Runtime:
    if R is None:
        raise RuntimeError("Runtime not initialised")
    return R
