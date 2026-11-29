"""Tools for OIDC clients."""

from __future__ import annotations

import base64
from typing import Annotated, Any

from pydantic import Field

from ..pocketid import q
from ..runtime import rt
from . import ALLOW, APPROVAL, CONFIRM, spec

A = "OIDC clients"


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
    """Turn the current state into a body for PUT /oidc/clients/:id (nothing gets lost)."""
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


@spec(A, read_only=True, stage=ALLOW)
async def list_clients(
    search: Annotated[str | None, Field(description="Optional search term (name)")] = None,
) -> dict:
    """Lists all OIDC clients in Pocket ID (ID, name, callbacks, public, PKCE, group restriction)."""
    items = await rt().api.list_all("/oidc/clients", search=search)
    return {"clients": [_summary(c) for c in items], "count": len(items)}


@spec(A, read_only=True, stage=ALLOW)
async def get_client(client_id: str) -> dict:
    """Shows an OIDC client with all settings, allowed groups and its secret list (without secret values)."""
    return await rt().api.get(f"/oidc/clients/{q(client_id)}")


@spec(A, read_only=False, stage=CONFIRM)
async def create_client(
    name: Annotated[str, Field(max_length=50)],
    callback_urls: Annotated[list[str], Field(description="Allowed redirect/callback URLs")],
    allowed_groups: Annotated[
        list[str] | None,
        Field(
            min_length=1,
            description="Groups (name or ID) that may sign in. Default: the groups allowed to use this MCP server",
        ),
    ] = None,
    description: str = "",
    logout_callback_urls: list[str] = [],
    backchannel_logout_url: str = "",
    is_public: Annotated[bool, Field(description="Public client without a secret (SPA/mobile)")] = False,
    pkce: bool = True,
    skip_consent: bool = False,
    launch_url: str | None = None,
    client_id: Annotated[str | None, Field(description="Custom client ID (optional, random otherwise)")] = None,
) -> dict:
    """Creates a new OIDC client, restricts it to the given groups and returns the client ID and (for
    confidential clients) the generated secret."""
    r = rt()
    allowed_groups = list(allowed_groups or r.cfg.allowed_groups)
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
        "note": "Store the secret safely now (e.g. in the app's .env, mode 600) – Pocket ID never shows it again.",
    }


@spec(A, read_only=False, stage=CONFIRM, target="client_id")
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
    """Changes settings of an OIDC client. Only the given fields are changed, everything else stays.
    Changes to callback URLs or 'public' always require approval."""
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


@spec(A, read_only=False, stage=CONFIRM, target="client_id")
async def set_client_logo(
    client_id: str,
    svg: Annotated[str | None, Field(description="SVG source of the logo")] = None,
    png_base64: Annotated[str | None, Field(description="PNG as base64 (alternative to svg)")] = None,
    dark: Annotated[bool, Field(description="Logo for dark mode instead of light mode")] = False,
) -> dict:
    """Uploads a logo (SVG or PNG, max. 2 MB) for an OIDC client."""
    if bool(svg) == bool(png_base64):
        raise ValueError("Provide exactly one of svg or png_base64")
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


@spec(A, read_only=False, stage=APPROVAL, target="client_id")
async def delete_client(client_id: str) -> dict:
    """Permanently deletes an OIDC client. Apps using it can no longer sign in afterwards."""
    await rt().api.delete(f"/oidc/clients/{q(client_id)}")
    return {"ok": True, "deleted": client_id}


@spec(A, read_only=False, stage=APPROVAL, target="client_id")
async def create_client_secret(
    client_id: str,
    expires_at: Annotated[str | None, Field(description="Expiry as ISO 8601, empty = never")] = None,
) -> dict:
    """Creates an additional client secret and returns it once. Old secrets stay valid until they are
    removed with delete_client_secret."""
    body: dict[str, Any] = {}
    if expires_at:
        body["expiresAt"] = expires_at
    created = await rt().api.post(f"/oidc/clients/{q(client_id)}/secrets", json=body)
    return {
        "client_id": client_id,
        "secret_id": created.get("id"),
        "client_secret": created.get("secret"),
        "note": "Store the secret safely now – Pocket ID never shows it again.",
    }


@spec(A, read_only=False, stage=APPROVAL, target="client_id")
async def delete_client_secret(client_id: str, secret_id: str) -> dict:
    """Removes a client secret (IDs are listed by get_client under credentials.secrets)."""
    await rt().api.delete(f"/oidc/clients/{q(client_id)}/secrets/{q(secret_id)}")
    return {"ok": True, "client_id": client_id, "deleted_secret": secret_id}


@spec(A, read_only=False, stage=APPROVAL, target="client_id")
async def set_client_allowed_groups(
    client_id: str,
    groups: Annotated[
        list[str],
        Field(description="Groups (name or ID). Empty list = EVERY Pocket ID user may sign in."),
    ],
) -> dict:
    """Sets which groups may sign in to a client (replaces the current list)."""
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
    return {"ok": True, "client_id": client_id, "allowed_groups": groups, "unrestricted": not restricted}
