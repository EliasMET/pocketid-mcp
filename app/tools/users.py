"""Tools for users."""

from __future__ import annotations

from typing import Annotated, Any

from pydantic import Field

from ..pocketid import q
from ..runtime import rt
from . import ALLOW, APPROVAL, CONFIRM, spec

A = "Users"


def _summary(u: dict) -> dict:
    return {
        "id": u["id"],
        "username": u["username"],
        "displayName": u.get("displayName"),
        "email": u.get("email"),
        "emailVerified": u.get("emailVerified"),
        "isAdmin": u.get("isAdmin"),
        "disabled": u.get("disabled"),
        "groups": [g["name"] for g in (u.get("userGroups") or [])],
    }


def _update_body(u: dict) -> dict:
    return {
        "username": u["username"],
        "email": u.get("email"),
        "emailVerified": bool(u.get("emailVerified")),
        "firstName": u.get("firstName") or "",
        "lastName": u.get("lastName") or "",
        "displayName": u.get("displayName") or "",
        "isAdmin": bool(u.get("isAdmin")),
        "locale": u.get("locale"),
        "disabled": bool(u.get("disabled")),
    }


@spec(A, read_only=True, stage=ALLOW)
async def list_users(
    search: Annotated[str | None, Field(description="Optional search term (name, email)")] = None,
) -> dict:
    """Lists users in Pocket ID with their groups, admin and disabled status."""
    items = await rt().api.list_all("/users", search=search)
    return {"users": [_summary(u) for u in items], "count": len(items)}


@spec(A, read_only=True, stage=ALLOW)
async def get_user(user_id: Annotated[str, Field(description="User ID or username")]) -> dict:
    """Shows a user with all fields, groups and custom claims."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    return await r.api.get(f"/users/{q(uid)}")


@spec(A, read_only=True, stage=ALLOW)
async def list_user_passkeys(user_id: Annotated[str, Field(description="User ID or username")]) -> dict:
    """Lists a user's passkeys (name, creation date, backup status)."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    creds = await r.api.get(f"/users/{q(uid)}/webauthn-credentials")
    return {
        "user_id": uid,
        "passkeys": [
            {k: c.get(k) for k in ("id", "name", "createdAt", "backupEligible", "backupState", "aaguid")}
            for c in creds or []
        ],
    }


@spec(A, read_only=False, stage=CONFIRM)
async def create_user(
    username: Annotated[str, Field(max_length=50)],
    first_name: str = "",
    last_name: str = "",
    display_name: str = "",
    email: str | None = None,
    email_verified: bool = False,
    groups: Annotated[list[str], Field(description="Groups (name or ID)")] = [],
    is_admin: Annotated[bool, Field(description="Pocket ID administrator (always requires approval)")] = False,
    locale: str | None = None,
) -> dict:
    """Creates a user. The user has no passkey yet – use create_one_time_login for that.
    Admin rights or protected groups always require approval."""
    r = rt()
    body: dict[str, Any] = {
        "username": username,
        "email": email,
        "emailVerified": email_verified,
        "firstName": first_name,
        "lastName": last_name,
        "displayName": display_name or f"{first_name} {last_name}".strip() or username,
        "isAdmin": is_admin,
        "locale": locale,
        "disabled": False,
        "userGroupIds": await r.resolve_group_ids(groups) if groups else [],
    }
    created = await r.api.post("/users", json=body)
    return _summary(created)


@spec(A, read_only=False, stage=CONFIRM, target="user_id")
async def update_user(
    user_id: Annotated[str, Field(description="User ID or username")],
    username: str | None = None,
    first_name: str | None = None,
    last_name: str | None = None,
    display_name: str | None = None,
    email: str | None = None,
    email_verified: bool | None = None,
    is_admin: bool | None = None,
    disabled: bool | None = None,
    locale: str | None = None,
) -> dict:
    """Changes fields of a user. Only the given fields are changed. Disabling (disabled=true) and admin
    rights always require approval."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    current = await r.api.get(f"/users/{q(uid)}")
    body = _update_body(current)
    for key, val in {
        "username": username,
        "firstName": first_name,
        "lastName": last_name,
        "displayName": display_name,
        "email": email,
        "emailVerified": email_verified,
        "isAdmin": is_admin,
        "disabled": disabled,
        "locale": locale,
    }.items():
        if val is not None:
            body[key] = val
    await r.api.put(f"/users/{q(uid)}", json=body)
    # The PUT response has no groups – read the full state again
    return _summary(await r.api.get(f"/users/{q(uid)}"))


@spec(A, read_only=False, stage=APPROVAL, target="user_id")
async def delete_user(user_id: Annotated[str, Field(description="User ID or username")]) -> dict:
    """Permanently deletes a user including their passkeys."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    await r.api.delete(f"/users/{q(uid)}")
    return {"ok": True, "deleted": uid}


@spec(A, read_only=False, stage=APPROVAL, target="user_id")
async def set_user_groups(
    user_id: Annotated[str, Field(description="User ID or username")],
    groups: Annotated[list[str], Field(description="Complete new list of groups (name or ID)")],
) -> dict:
    """Sets a user's groups (replaces the current list)."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    ids = await r.resolve_group_ids(groups)
    await r.api.put(f"/users/{q(uid)}/user-groups", json={"userGroupIds": ids})
    r.invalidate_groups()
    return _summary(await r.api.get(f"/users/{q(uid)}"))


@spec(A, read_only=False, stage=APPROVAL, target="user_id")
async def create_one_time_login(
    user_id: Annotated[str, Field(description="User ID or username")],
    minutes: Annotated[int, Field(ge=1, le=1440, description="Validity in minutes")] = 15,
) -> dict:
    """Creates a one-time login link (e.g. so a new user can register their first passkey)."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    res = await r.api.post(f"/users/{q(uid)}/one-time-access-token", json={"ttl": f"{minutes}m"})
    token = res["token"]
    return {
        "user_id": uid,
        "link": f"{r.cfg.pocketid_public_url}/lc/{token}",
        "valid_minutes": minutes,
        "note": "Only give the link to the person concerned – it signs them in without a passkey.",
    }


@spec(A, read_only=False, stage=APPROVAL, target="user_id")
async def delete_user_passkey(
    user_id: Annotated[str, Field(description="User ID or username")],
    passkey_id: Annotated[str, Field(description="ID from list_user_passkeys")],
) -> dict:
    """Removes a passkey of a user."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    await r.api.delete(f"/users/{q(uid)}/webauthn-credentials/{q(passkey_id)}")
    return {"ok": True, "user_id": uid, "deleted_passkey": passkey_id}
