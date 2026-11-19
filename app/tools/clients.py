"""Werkzeuge für OIDC-Clients."""

from __future__ import annotations

import base64
from typing import Annotated, Any

from pydantic import Field

from ..pocketid import q
from ..runtime import rt
from . import FREI, FREIGABE, RUECKFRAGE, spec

A = "OIDC-Clients"


def _summary(c: dict) -> dict:
    return {
        "id": c["id"],
        "name": c["name"],
        "callbackURLs": c.get("callbackURLs") or [],
        "isPublic": c.get("isPublic"),
        "pkceEnabled": c.get("pkceEnabled"),
        "skipConsent": c.get("skipConsent"),
        "isGroupRestricted": c.get("isGroupRestricted"),
        "hasLogo": c.get("hasLogo"),
    }


def _update_body(c: dict) -> dict:
    """Aktuellen Stand in den Body für PUT /oidc/clients/:id übersetzen (nichts geht verloren)."""
    creds = c.get("credentials") or {}
    return {
        "name": c["name"],
        "description": c.get("description") or "",
        "callbackURLs": c.get("callbackURLs") or [],
        "logoutCallbackURLs": c.get("logoutCallbackURLs") or [],
        "backchannelLogoutURL": c.get("backchannelLogoutURL") or "",
        "isPublic": bool(c.get("isPublic")),
        "pkceEnabled": bool(c.get("pkceEnabled")),
        "requiresReauthentication": bool(c.get("requiresReauthentication")),
        "requiresPushedAuthorizationRequests": bool(c.get("requiresPushedAuthorizationRequests")),
        "skipConsent": bool(c.get("skipConsent")),
        "credentials": {"federatedIdentities": creds.get("federatedIdentities") or []},
        "launchURL": c.get("launchURL"),
        "hasLogo": bool(c.get("hasLogo")),
        "hasDarkLogo": bool(c.get("hasDarkLogo")),
        "logoUrl": None,
        "darkLogoUrl": None,
        "isGroupRestricted": bool(c.get("isGroupRestricted")),
        "accessTokenDurationMinutes": c.get("accessTokenDurationMinutes") or 0,
        "refreshTokenDurationMinutes": c.get("refreshTokenDurationMinutes") or 0,
    }


@spec(A, read_only=True, stage=FREI)
async def list_clients(
    search: Annotated[str | None, Field(description="Optionaler Suchbegriff (Name)")] = None,
) -> dict:
    """Listet alle OIDC-Clients in Pocket ID (ID, Name, Callbacks, öffentlich, PKCE, Gruppenbeschränkung)."""
    items = await rt().api.list_all("/oidc/clients", search=search)
    return {"clients": [_summary(c) for c in items], "count": len(items)}


@spec(A, read_only=True, stage=FREI)
async def get_client(client_id: str) -> dict:
    """Zeigt einen OIDC-Client mit allen Einstellungen, erlaubten Gruppen und Secret-Liste (ohne Secret-Werte)."""
    return await rt().api.get(f"/oidc/clients/{q(client_id)}")


@spec(A, read_only=False, stage=RUECKFRAGE)
async def create_client(
    name: Annotated[str, Field(max_length=50)],
    callback_urls: Annotated[list[str], Field(description="Erlaubte Redirect-/Callback-URLs")],
    allowed_groups: Annotated[
        list[str],
        Field(min_length=1, description="Gruppen (Name oder ID), die sich anmelden dürfen. Standard: akadmins"),
    ] = ["akadmins"],
    description: str = "",
    logout_callback_urls: list[str] = [],
    backchannel_logout_url: str = "",
    is_public: Annotated[bool, Field(description="Öffentlicher Client ohne Secret (SPA/Mobile)")] = False,
    pkce: bool = True,
    skip_consent: bool = False,
    launch_url: str | None = None,
    client_id: Annotated[str | None, Field(description="Eigene Client-ID (optional, sonst zufällig)")] = None,
) -> dict:
    """Legt einen neuen OIDC-Client an, beschränkt ihn auf die angegebenen Gruppen und gibt Client-ID und
    (bei vertraulichen Clients) das erzeugte Secret zurück."""
    r = rt()
    group_ids = await r.resolve_group_ids(allowed_groups)
    body: dict[str, Any] = {
        "name": name,
        "description": description,
        "callbackURLs": callback_urls,
        "logoutCallbackURLs": logout_callback_urls,
        "backchannelLogoutURL": backchannel_logout_url,
        "isPublic": is_public,
        "pkceEnabled": pkce or is_public,
        "requiresReauthentication": False,
        "requiresPushedAuthorizationRequests": False,
        "skipConsent": skip_consent,
        "credentials": {"federatedIdentities": []},
        "launchURL": launch_url,
        "hasLogo": False,
        "hasDarkLogo": False,
        "isGroupRestricted": True,
    }
    if client_id:
        body["id"] = client_id
    created = await r.api.post("/oidc/clients", json=body)
    cid = created["id"]
    await r.api.put(f"/oidc/clients/{q(cid)}/allowed-user-groups", json={"userGroupIds": group_ids})
    secret = (created.get("createdSecret") or {}).get("secret")
    return {
        "client_id": cid,
        "name": created["name"],
        "client_secret": secret,
        "allowed_groups": allowed_groups,
        "issuer": r.cfg.pocketid_public_url,
        "discovery": f"{r.cfg.pocketid_public_url}/.well-known/openid-configuration",
        "hinweis": "Secret jetzt sicher ablegen (z. B. .env der App, 600) – Pocket ID zeigt es nie wieder.",
    }


@spec(A, read_only=False, stage=RUECKFRAGE, target="client_id")
async def update_client(
    client_id: str,
    name: str | None = None,
    description: str | None = None,
    callback_urls: list[str] | None = None,
    logout_callback_urls: list[str] | None = None,
    backchannel_logout_url: str | None = None,
    is_public: bool | None = None,
    pkce: bool | None = None,
    skip_consent: bool | None = None,
    requires_reauthentication: bool | None = None,
    launch_url: str | None = None,
    access_token_minutes: int | None = None,
    refresh_token_minutes: int | None = None,
) -> dict:
    """Ändert Einstellungen eines OIDC-Clients. Nur angegebene Felder werden geändert, alles andere bleibt.
    Änderungen an Callback-URLs oder 'öffentlich' brauchen immer eine Freigabe."""
    api = rt().api
    current = await api.get(f"/oidc/clients/{q(client_id)}")
    body = _update_body(current)
    for key, val in {
        "name": name,
        "description": description,
        "callbackURLs": callback_urls,
        "logoutCallbackURLs": logout_callback_urls,
        "backchannelLogoutURL": backchannel_logout_url,
        "isPublic": is_public,
        "pkceEnabled": pkce,
        "skipConsent": skip_consent,
        "requiresReauthentication": requires_reauthentication,
        "launchURL": launch_url,
        "accessTokenDurationMinutes": access_token_minutes,
        "refreshTokenDurationMinutes": refresh_token_minutes,
    }.items():
        if val is not None:
            body[key] = val
    updated = await api.put(f"/oidc/clients/{q(client_id)}", json=body)
    return _summary(updated)


@spec(A, read_only=False, stage=RUECKFRAGE, target="client_id")
async def set_client_logo(
    client_id: str,
    svg: Annotated[str | None, Field(description="SVG-Quelltext des Logos")] = None,
    png_base64: Annotated[str | None, Field(description="PNG als Base64 (alternativ zu svg)")] = None,
    dark: Annotated[bool, Field(description="Logo für den dunklen Modus statt des hellen")] = False,
) -> dict:
    """Lädt ein Logo (SVG oder PNG, max. 2 MB) für einen OIDC-Client hoch."""
    if bool(svg) == bool(png_base64):
        raise ValueError("Genau eins von svg oder png_base64 angeben")
    if svg:
        data, fname, ctype = svg.encode(), "logo.svg", "image/svg+xml"
    else:
        data, fname, ctype = base64.b64decode(png_base64 or ""), "logo.png", "image/png"
    await rt().api.request(
        "POST",
        f"/oidc/clients/{q(client_id)}/logo",
        params={"light": "false" if dark else "true"},
        files={"file": (fname, data, ctype)},
    )
    return {"ok": True, "client_id": client_id, "dark": dark}


@spec(A, read_only=False, stage=FREIGABE, target="client_id")
async def delete_client(client_id: str) -> dict:
    """Löscht einen OIDC-Client endgültig. Alle Apps, die ihn nutzen, können sich danach nicht mehr anmelden."""
    await rt().api.delete(f"/oidc/clients/{q(client_id)}")
    return {"ok": True, "deleted": client_id}


@spec(A, read_only=False, stage=FREIGABE, target="client_id")
async def create_client_secret(
    client_id: str,
    expires_at: Annotated[str | None, Field(description="Ablaufzeit ISO 8601, leer = unbegrenzt")] = None,
) -> dict:
    """Erzeugt ein zusätzliches Client-Secret und gibt es einmalig zurück. Alte Secrets bleiben gültig,
    bis sie mit delete_client_secret entfernt werden."""
    body: dict[str, Any] = {}
    if expires_at:
        body["expiresAt"] = expires_at
    created = await rt().api.post(f"/oidc/clients/{q(client_id)}/secrets", json=body)
    return {
        "client_id": client_id,
        "secret_id": created.get("id"),
        "client_secret": created.get("secret"),
        "hinweis": "Secret jetzt sicher ablegen – Pocket ID zeigt es nie wieder.",
    }


@spec(A, read_only=False, stage=FREIGABE, target="client_id")
async def delete_client_secret(client_id: str, secret_id: str) -> dict:
    """Entfernt ein Client-Secret (IDs stehen in get_client unter credentials.secrets)."""
    await rt().api.delete(f"/oidc/clients/{q(client_id)}/secrets/{q(secret_id)}")
    return {"ok": True, "client_id": client_id, "deleted_secret": secret_id}


@spec(A, read_only=False, stage=FREIGABE, target="client_id")
async def set_client_allowed_groups(
    client_id: str,
    groups: Annotated[
        list[str],
        Field(description="Gruppen (Name oder ID). Leere Liste = JEDER Pocket-ID-Benutzer darf sich anmelden."),
    ],
) -> dict:
    """Legt fest, welche Gruppen sich bei einem Client anmelden dürfen (ersetzt die bisherige Liste)."""
    r = rt()
    group_ids = await r.resolve_group_ids(groups)
    current = await r.api.get(f"/oidc/clients/{q(client_id)}")
    restricted = bool(group_ids)
    if bool(current.get("isGroupRestricted")) != restricted:
        body = _update_body(current)
        body["isGroupRestricted"] = restricted
        await r.api.put(f"/oidc/clients/{q(client_id)}", json=body)
    if restricted:
        await r.api.put(f"/oidc/clients/{q(client_id)}/allowed-user-groups", json={"userGroupIds": group_ids})
    return {"ok": True, "client_id": client_id, "allowed_groups": groups, "unbeschraenkt": not restricted}
