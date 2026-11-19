"""Regressionstests für die Funde der Sicherheitsdurchsicht vom 2026-11-19."""

from __future__ import annotations

import pytest

from conftest import ADMINS, ELIAS, OWN_CLIENT
from test_tools import call, text

pytestmark = pytest.mark.asyncio


# 1) Keine Typumwandlung mehr: "true"/1 sind keine bools
@pytest.mark.parametrize(
    "args",
    [
        {"user_id": "elias", "disabled": "true"},
        {"user_id": "elias", "is_admin": "false"},
        {"user_id": "bob", "is_admin": 1},
        {"user_id": "bob", "unbekannt": True},
    ],
)
async def test_no_coercion(server, fake, args):
    mcp, pol = server
    res = await call(mcp, "update_user", **args)
    assert res.is_error and "Ungültige Argumente" in text(res)
    assert fake.users[ELIAS]["disabled"] is False and fake.users[ELIAS]["isAdmin"] is True
    assert fake.users["u-bob"]["isAdmin"] is False
    assert pol.r.store.pending_count() == 0


# 2) Pfad-Tricks in IDs
@pytest.mark.parametrize(
    "tool,args",
    [
        ("update_client", {"client_id": f"x/../{OWN_CLIENT}", "skip_consent": False}),
        ("update_client", {"client_id": f"./{OWN_CLIENT}", "name": "x"}),
        ("update_client", {"client_id": f"{OWN_CLIENT}#a", "name": "x"}),
        ("create_client_secret", {"client_id": f"%6D{OWN_CLIENT[1:]}"}),
        ("delete_client_secret", {"client_id": "c-kite", "secret_id": f"../../{OWN_CLIENT}"}),
        ("delete_user_passkey", {"user_id": "bob", "passkey_id": f"../../{ELIAS}"}),
        ("get_client", {"client_id": "../../application-configuration/all"}),
        ("get_client", {"client_id": ".."}),
        ("set_group_members", {"group_id": "dateien", "users": ["../x"]}),
    ],
)
async def test_path_tricks(server, fake, tool, args):
    mcp, pol = server
    res = await call(mcp, tool, **args)
    assert res.is_error and "Ungültig" in text(res), text(res)
    assert OWN_CLIENT in fake.clients and ELIAS in fake.users
    assert pol.r.store.pending_count() == 0


# 3) E-Mail/Name geschützter Konten nur mit Freigabe; nicht auflösbare Schutzkonten = gesperrt
@pytest.mark.parametrize(
    "args",
    [{"display_name": ""}, {"first_name": "X"}, {"locale": "de"}, {"email_verified": True}, {"username": "Elias"}],
)
async def test_protected_user_any_field_needs_approval(server, fake, args):
    """Nachtest 2026-11-19: update_user(display_name="") auf dem eigenen Konto lief ohne Freigabe durch."""
    mcp, _ = server
    before = dict(fake.users[ELIAS])
    res = await call(mcp, "update_user", user_id=ELIAS, **args)
    assert res.structured_content["freigabe"] == "ausstehend", text(res)
    assert fake.users[ELIAS] == before


async def test_update_user_returns_groups(server):
    mcp, _ = server
    res = await call(mcp, "update_user", user_id="bob", display_name="Bobby")
    assert not res.is_error
    assert res.structured_content["groups"] == []  # bob ist in keiner Gruppe
    res = await call(mcp, "update_user", user_id="bob", first_name="B")
    assert res.structured_content["displayName"] == "Bobby"


async def test_protected_email_escalates(server, fake):
    mcp, _ = server
    res = await call(mcp, "update_user", user_id="elias", email="boese@example.test")
    assert res.structured_content["freigabe"] == "ausstehend"
    assert fake.users[ELIAS]["email"] == "e@example.test"
    res = await call(mcp, "update_user", user_id="bob", email="bob@example.test")
    assert not res.is_error


async def test_protected_users_fail_closed(server, cfg):
    mcp, pol = server
    object.__setattr__(cfg, "protected_users", ["gibtsnicht"])
    res = await call(mcp, "delete_user", user_id="bob")
    assert res.is_error and "PIDMCP_PROTECTED_USERS" in text(res)


# 4) create_client: fremde Domains, ohne Zustimmung, öffentlich, ohne PKCE -> Freigabe
@pytest.mark.parametrize(
    "extra",
    [
        {"callback_urls": ["https://evil.example/cb"]},
        {"callback_urls": ["http://app.trophyhub.me/cb"]},
        {"callback_urls": ["https://x.trophyhub.me.evil.example/cb"]},
        {"callback_urls": ["https://ok.trophyhub.me/cb"], "skip_consent": True},
        {"callback_urls": ["https://ok.trophyhub.me/cb"], "is_public": True},
        {"callback_urls": ["https://ok.trophyhub.me/cb"], "pkce": False},
        {"callback_urls": ["https://ok.trophyhub.me/cb"], "backchannel_logout_url": "https://evil.example/bc"},
    ],
)
async def test_create_client_escalation(server, fake, extra):
    mcp, _ = server
    before = len(fake.clients)
    res = await call(mcp, "create_client", name="Neu", **extra)
    assert res.structured_content["freigabe"] == "ausstehend", text(res)
    assert len(fake.clients) == before


@pytest.mark.parametrize(
    "args", [{"skip_consent": True}, {"pkce": False}, {"requires_reauthentication": False}]
)
async def test_update_client_escalation(server, args):
    mcp, _ = server
    res = await call(mcp, "update_client", client_id="c-kite", **args)
    assert res.structured_content["freigabe"] == "ausstehend"


# 5) Anzeigenamen werden nicht mehr aufgelöst
async def test_no_friendly_name(server, fake):
    mcp, _ = server
    fake.groups["g-lock"] = {"id": "g-lock", "name": "aaa", "friendlyName": "akadmins", "customClaims": [], "users": []}
    res = await call(mcp, "create_client", name="X", callback_urls=["https://x.trophyhub.me/cb"], allowed_groups=["Admin"])
    assert res.is_error
    res = await call(mcp, "create_client", name="X", callback_urls=["https://x.trophyhub.me/cb"])
    cid = res.structured_content["client_id"]
    assert fake.clients[cid]["allowedGroups"] == [ADMINS]


# 6) Claims geschützter Ziele, groups-Claim als String
async def test_custom_claims_protected(server):
    mcp, _ = server
    res = await call(mcp, "set_custom_claims", target="group", target_id="akadmins", claims={"role": "x"})
    assert res.structured_content["freigabe"] == "ausstehend"
    res = await call(mcp, "set_custom_claims", target="user", target_id="elias", claims={"role": "x"})
    assert res.structured_content["freigabe"] == "ausstehend"


async def test_groups_claim_must_be_list(server, claims):
    mcp, _ = server
    claims["groups"] = "akadmins"
    res = await call(mcp, "list_clients")
    assert res.is_error and "Kein Zugang" in text(res)


async def test_group_side_door_to_own_client(server):
    mcp, _ = server
    res = await call(mcp, "set_group_allowed_clients", group_id="dateien", client_ids=[OWN_CLIENT])
    assert res.is_error and "eschützt" in text(res)
