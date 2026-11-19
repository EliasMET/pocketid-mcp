"""Werkzeuge für Benutzer."""

from __future__ import annotations

from typing import Annotated, Any

from pydantic import Field

from ..pocketid import q
from ..runtime import rt
from . import FREI, FREIGABE, RUECKFRAGE, spec

A = "Benutzer"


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


@spec(A, read_only=True, stage=FREI)
async def list_users(
    search: Annotated[str | None, Field(description="Optionaler Suchbegriff (Name, E-Mail)")] = None,
) -> dict:
    """Listet Benutzer in Pocket ID mit Gruppen, Admin- und Sperrstatus."""
    items = await rt().api.list_all("/users", search=search)
    return {"users": [_summary(u) for u in items], "count": len(items)}


@spec(A, read_only=True, stage=FREI)
async def get_user(user_id: Annotated[str, Field(description="Benutzer-ID oder Benutzername")]) -> dict:
    """Zeigt einen Benutzer mit allen Feldern, Gruppen und eigenen Claims."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    return await r.api.get(f"/users/{q(uid)}")


@spec(A, read_only=True, stage=FREI)
async def list_user_passkeys(user_id: Annotated[str, Field(description="Benutzer-ID oder Benutzername")]) -> dict:
    """Listet die Passkeys eines Benutzers (Name, Anlagedatum, Backup-Status)."""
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


@spec(A, read_only=False, stage=RUECKFRAGE)
async def create_user(
    username: Annotated[str, Field(max_length=50)],
    first_name: str = "",
    last_name: str = "",
    display_name: str = "",
    email: str | None = None,
    email_verified: bool = False,
    groups: Annotated[list[str], Field(description="Gruppen (Name oder ID)")] = [],
    is_admin: Annotated[bool, Field(description="Pocket-ID-Administrator (braucht immer Freigabe)")] = False,
    locale: str | None = None,
) -> dict:
    """Legt einen Benutzer an. Er hat danach noch keinen Passkey – dafür create_one_time_login nutzen.
    Admin-Rechte oder geschützte Gruppen brauchen immer eine Freigabe."""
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


@spec(A, read_only=False, stage=RUECKFRAGE, target="user_id")
async def update_user(
    user_id: Annotated[str, Field(description="Benutzer-ID oder Benutzername")],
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
    """Ändert Felder eines Benutzers. Nur angegebene Felder werden geändert. Sperren (disabled=true) und
    Admin-Rechte brauchen immer eine Freigabe."""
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
    # Die PUT-Antwort enthält keine Gruppen – vollständigen Stand neu lesen
    return _summary(await r.api.get(f"/users/{q(uid)}"))


@spec(A, read_only=False, stage=FREIGABE, target="user_id")
async def delete_user(user_id: Annotated[str, Field(description="Benutzer-ID oder Benutzername")]) -> dict:
    """Löscht einen Benutzer endgültig samt Passkeys."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    await r.api.delete(f"/users/{q(uid)}")
    return {"ok": True, "deleted": uid}


@spec(A, read_only=False, stage=FREIGABE, target="user_id")
async def set_user_groups(
    user_id: Annotated[str, Field(description="Benutzer-ID oder Benutzername")],
    groups: Annotated[list[str], Field(description="Vollständige neue Gruppenliste (Name oder ID)")],
) -> dict:
    """Setzt die Gruppen eines Benutzers (ersetzt die bisherige Liste)."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    ids = await r.resolve_group_ids(groups)
    await r.api.put(f"/users/{q(uid)}/user-groups", json={"userGroupIds": ids})
    r.invalidate_groups()
    return _summary(await r.api.get(f"/users/{q(uid)}"))


@spec(A, read_only=False, stage=FREIGABE, target="user_id")
async def create_one_time_login(
    user_id: Annotated[str, Field(description="Benutzer-ID oder Benutzername")],
    minutes: Annotated[int, Field(ge=1, le=1440, description="Gültigkeit in Minuten")] = 15,
) -> dict:
    """Erzeugt einen Einmal-Login-Link (z. B. damit ein neuer Benutzer seinen ersten Passkey anlegt)."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    res = await r.api.post(f"/users/{q(uid)}/one-time-access-token", json={"ttl": f"{minutes}m"})
    token = res["token"]
    return {
        "user_id": uid,
        "link": f"{r.cfg.pocketid_public_url}/lc/{token}",
        "gueltig_minuten": minutes,
        "hinweis": "Link nur an die betroffene Person geben, er meldet sie ohne Passkey an.",
    }


@spec(A, read_only=False, stage=FREIGABE, target="user_id")
async def delete_user_passkey(
    user_id: Annotated[str, Field(description="Benutzer-ID oder Benutzername")],
    passkey_id: Annotated[str, Field(description="ID aus list_user_passkeys")],
) -> dict:
    """Entfernt einen Passkey eines Benutzers."""
    r = rt()
    uid = await r.resolve_user_id(user_id)
    await r.api.delete(f"/users/{q(uid)}/webauthn-credentials/{q(passkey_id)}")
    return {"ok": True, "user_id": uid, "deleted_passkey": passkey_id}
