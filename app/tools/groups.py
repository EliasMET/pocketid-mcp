"""Werkzeuge für Gruppen und eigene Claims."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from ..pocketid import q
from ..runtime import rt
from . import FREI, FREIGABE, RUECKFRAGE, spec

A = "Gruppen & Claims"


async def _gid(group: str) -> str:
    return (await rt().resolve_group_ids([group]))[0]


@spec(A, read_only=True, stage=FREI)
async def list_groups(search: str | None = None) -> dict:
    """Listet alle Benutzergruppen (ID, Name, Anzeigename, Anzahl Mitglieder)."""
    items = await rt().api.list_all("/admin/user-groups", search=search)
    return {
        "groups": [
            {k: g.get(k) for k in ("id", "name", "friendlyName", "userCount")} for g in items
        ],
        "count": len(items),
    }


@spec(A, read_only=True, stage=FREI)
async def get_group(group_id: Annotated[str, Field(description="Gruppen-ID oder -Name")]) -> dict:
    """Zeigt eine Gruppe mit Mitgliedern, erlaubten Clients und eigenen Claims."""
    g = await rt().api.get(f"/admin/user-groups/{q(await _gid(group_id))}")
    return {
        "id": g["id"],
        "name": g["name"],
        "friendlyName": g.get("friendlyName"),
        "customClaims": g.get("customClaims") or [],
        "members": [{"id": u["id"], "username": u["username"]} for u in g.get("users") or []],
        "allowedOidcClients": [{"id": c["id"], "name": c["name"]} for c in (g.get("allowedClients") or g.get("allowedOidcClients")) or []],
    }


@spec(A, read_only=True, stage=FREI)
async def get_custom_claims(
    target: Literal["user", "group"],
    target_id: Annotated[str, Field(description="Benutzer bzw. Gruppe (ID oder Name)")],
) -> dict:
    """Zeigt die eigenen Claims eines Benutzers oder einer Gruppe."""
    r = rt()
    if target == "user":
        uid = await r.resolve_user_id(target_id)
        obj = await r.api.get(f"/admin/users/{q(uid)}")
    else:
        obj = await r.api.get(f"/admin/user-groups/{q(await _gid(target_id))}")
    return {"target": target, "id": obj["id"], "customClaims": obj.get("customClaims") or []}


@spec(A, read_only=False, stage=RUECKFRAGE)
async def create_group(
    name: Annotated[str, Field(min_length=2, max_length=255, description="Technischer Name (steht im groups-Claim)")],
    friendly_name: Annotated[str, Field(min_length=2, max_length=50, description="Anzeigename")],
) -> dict:
    """Legt eine neue Benutzergruppe an."""
    r = rt()
    g = await r.api.post("/admin/user-groups", json={"name": name, "friendlyName": friendly_name})
    r.invalidate_groups()
    return {k: g.get(k) for k in ("id", "name", "friendlyName")}


@spec(A, read_only=False, stage=RUECKFRAGE, target="group_id")
async def update_group(
    group_id: Annotated[str, Field(description="Gruppen-ID oder -Name")],
    name: str | None = None,
    friendly_name: str | None = None,
) -> dict:
    """Benennt eine Gruppe um (technischer Name und/oder Anzeigename)."""
    r = rt()
    gid = await _gid(group_id)
    body = {k: v for k, v in {"name": name, "friendlyName": friendly_name}.items() if v}
    g = await r.api.patch(f"/admin/user-groups/{q(gid)}", json=body) if body else await r.api.get(f"/admin/user-groups/{q(gid)}")
    r.invalidate_groups()
    return {k: g.get(k) for k in ("id", "name", "friendlyName")}


@spec(A, read_only=False, stage=RUECKFRAGE)
async def set_custom_claims(
    target: Literal["user", "group"],
    target_id: Annotated[str, Field(description="Benutzer bzw. Gruppe (ID oder Name)")],
    claims: Annotated[dict[str, str], Field(description="Vollständige neue Claim-Liste {schlüssel: wert}")],
) -> dict:
    """Setzt die eigenen Claims eines Benutzers oder einer Gruppe (ersetzt die bisherigen)."""
    r = rt()
    body = [{"key": k, "value": v} for k, v in claims.items()]
    if target == "user":
        tid = await r.resolve_user_id(target_id)
        res = await r.api.put(f"/admin/custom-claims/user/{q(tid)}", json=body)
    else:
        tid = await _gid(target_id)
        res = await r.api.put(f"/admin/custom-claims/user-group/{q(tid)}", json=body)
    return {"target": target, "id": tid, "customClaims": res}


@spec(A, read_only=False, stage=FREIGABE, target="group_id")
async def delete_group(group_id: Annotated[str, Field(description="Gruppen-ID oder -Name")]) -> dict:
    """Löscht eine Gruppe. Clients, die nur diese Gruppe erlauben, sperren danach alle aus."""
    r = rt()
    gid = await _gid(group_id)
    await r.api.delete(f"/admin/user-groups/{q(gid)}")
    r.invalidate_groups()
    return {"ok": True, "deleted": gid}


@spec(A, read_only=False, stage=FREIGABE, target="group_id")
async def set_group_members(
    group_id: Annotated[str, Field(description="Gruppen-ID oder -Name")],
    users: Annotated[list[str], Field(description="Vollständige neue Mitgliederliste (Benutzer-ID oder -name)")],
) -> dict:
    """Setzt die Mitglieder einer Gruppe (ersetzt die bisherige Liste)."""
    r = rt()
    gid = await _gid(group_id)
    ids = [await r.resolve_user_id(u) for u in users]
    await r.api.put(f"/admin/user-groups/{q(gid)}/users", json={"userIds": ids})
    r.invalidate_groups()
    return {"ok": True, "group_id": gid, "members": users}


@spec(A, read_only=False, stage=FREIGABE, target="group_id")
async def set_group_allowed_clients(
    group_id: Annotated[str, Field(description="Gruppen-ID oder -Name")],
    client_ids: Annotated[list[str], Field(description="Vollständige Liste der Client-IDs, bei denen die Gruppe erlaubt ist")],
) -> dict:
    """Legt fest, bei welchen OIDC-Clients diese Gruppe erlaubt ist (ersetzt die bisherige Liste)."""
    r = rt()
    gid = await _gid(group_id)
    await r.api.put(f"/admin/user-groups/{q(gid)}/allowed-clients", json={"clientIds": client_ids})
    return {"ok": True, "group_id": gid, "allowed_clients": client_ids}
