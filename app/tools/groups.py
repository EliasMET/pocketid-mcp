"""Tools for groups and custom claims."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from ..pocketid import q
from ..runtime import rt
from . import ALLOW, APPROVAL, CONFIRM, spec

A = "Groups & claims"


async def _gid(group: str) -> str:
    return (await rt().resolve_group_ids([group]))[0]


@spec(A, read_only=True, stage=ALLOW)
async def list_groups(search: str | None = None) -> dict:
    """Lists all user groups (ID, name, friendly name, member count)."""
    items = await rt().api.list_all("/user-groups", search=search)
    return {
        "groups": [
            {k: g.get(k) for k in ("id", "name", "friendlyName", "userCount")} for g in items
        ],
        "count": len(items),
    }


@spec(A, read_only=True, stage=ALLOW)
async def get_group(group_id: Annotated[str, Field(description="Group ID or name")]) -> dict:
    """Shows a group with its members, allowed clients and custom claims."""
    g = await rt().api.get(f"/user-groups/{q(await _gid(group_id))}")
    return {
        "id": g["id"],
        "name": g["name"],
        "friendlyName": g.get("friendlyName"),
        "customClaims": g.get("customClaims") or [],
        "members": [{"id": u["id"], "username": u["username"]} for u in g.get("users") or []],
        "allowedOidcClients": [{"id": c["id"], "name": c["name"]} for c in g.get("allowedOidcClients") or []],
    }


@spec(A, read_only=True, stage=ALLOW)
async def get_custom_claims(
    target: Literal["user", "group"],
    target_id: Annotated[str, Field(description="User or group (ID or name)")],
) -> dict:
    """Shows the custom claims of a user or group."""
    r = rt()
    if target == "user":
        uid = await r.resolve_user_id(target_id)
        obj = await r.api.get(f"/users/{q(uid)}")
    else:
        obj = await r.api.get(f"/user-groups/{q(await _gid(target_id))}")
    return {"target": target, "id": obj["id"], "customClaims": obj.get("customClaims") or []}


@spec(A, read_only=False, stage=CONFIRM)
async def create_group(
    name: Annotated[str, Field(min_length=2, max_length=255, description="Technical name (appears in the groups claim)")],
    friendly_name: Annotated[str, Field(min_length=2, max_length=50, description="Display name")],
) -> dict:
    """Creates a new user group."""
    r = rt()
    g = await r.api.post("/user-groups", json={"name": name, "friendlyName": friendly_name})
    r.invalidate_groups()
    return {k: g.get(k) for k in ("id", "name", "friendlyName")}


@spec(A, read_only=False, stage=CONFIRM, target="group_id")
async def update_group(
    group_id: Annotated[str, Field(description="Group ID or name")],
    name: str | None = None,
    friendly_name: str | None = None,
) -> dict:
    """Renames a group (technical name and/or display name)."""
    r = rt()
    gid = await _gid(group_id)
    current = await r.api.get(f"/user-groups/{q(gid)}")
    body = {"name": name or current["name"], "friendlyName": friendly_name or current["friendlyName"]}
    g = await r.api.put(f"/user-groups/{q(gid)}", json=body)
    r.invalidate_groups()
    return {k: g.get(k) for k in ("id", "name", "friendlyName")}


@spec(A, read_only=False, stage=CONFIRM)
async def set_custom_claims(
    target: Literal["user", "group"],
    target_id: Annotated[str, Field(description="User or group (ID or name)")],
    claims: Annotated[dict[str, str], Field(description="Complete new claim list {key: value}")],
) -> dict:
    """Sets the custom claims of a user or group (replaces the current ones)."""
    r = rt()
    body = [{"key": k, "value": v} for k, v in claims.items()]
    if target == "user":
        tid = await r.resolve_user_id(target_id)
        res = await r.api.put(f"/custom-claims/user/{q(tid)}", json=body)
    else:
        tid = await _gid(target_id)
        res = await r.api.put(f"/custom-claims/user-group/{q(tid)}", json=body)
    return {"target": target, "id": tid, "customClaims": res}


@spec(A, read_only=False, stage=APPROVAL, target="group_id")
async def delete_group(group_id: Annotated[str, Field(description="Group ID or name")]) -> dict:
    """Deletes a group. Clients that only allow this group lock everyone out afterwards."""
    r = rt()
    gid = await _gid(group_id)
    await r.api.delete(f"/user-groups/{q(gid)}")
    r.invalidate_groups()
    return {"ok": True, "deleted": gid}


@spec(A, read_only=False, stage=APPROVAL, target="group_id")
async def set_group_members(
    group_id: Annotated[str, Field(description="Group ID or name")],
    users: Annotated[list[str], Field(description="Complete new member list (user ID or username)")],
) -> dict:
    """Sets the members of a group (replaces the current list)."""
    r = rt()
    gid = await _gid(group_id)
    ids = [await r.resolve_user_id(u) for u in users]
    await r.api.put(f"/user-groups/{q(gid)}/users", json={"userIds": ids})
    r.invalidate_groups()
    return {"ok": True, "group_id": gid, "members": users}


@spec(A, read_only=False, stage=APPROVAL, target="group_id")
async def set_group_allowed_clients(
    group_id: Annotated[str, Field(description="Group ID or name")],
    client_ids: Annotated[list[str], Field(description="Complete list of client IDs the group is allowed for")],
) -> dict:
    """Sets which OIDC clients this group is allowed for (replaces the current list)."""
    r = rt()
    gid = await _gid(group_id)
    await r.api.put(f"/user-groups/{q(gid)}/allowed-oidc-clients", json={"oidcClientIds": client_ids})
    return {"ok": True, "group_id": gid, "allowed_clients": client_ids}
