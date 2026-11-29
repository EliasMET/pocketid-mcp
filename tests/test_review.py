"""Regression tests for the findings of the security review of 2026-11-19."""

from __future__ import annotations

import pytest

from conftest import ADMINS, ALICE, OWN_CLIENT
from test_tools import call, text

pytestmark = pytest.mark.asyncio


# 1) No more coercion: "true"/1 are not bools
@pytest.mark.parametrize(
    "args",
    [
        {"user_id": "alice", "disabled": "true"},
        {"user_id": "alice", "is_admin": "false"},
        {"user_id": "bob", "is_admin": 1},
        {"user_id": "bob", "unknown": True},
    ],
)
async def test_no_coercion(server, fake, args):
    mcp, pol = server
    res = await call(mcp, "update_user", **args)
    assert res.is_error and "Invalid arguments" in text(res)
    assert fake.users[ALICE]["disabled"] is False and fake.users[ALICE]["isAdmin"] is True
    assert fake.users["u-bob"]["isAdmin"] is False
    assert pol.r.store.pending_count() == 0


# 2) Path tricks in IDs
@pytest.mark.parametrize(
    "tool,args",
    [
        ("update_client", {"client_id": f"x/../{OWN_CLIENT}", "skip_consent": False}),
        ("update_client", {"client_id": f"./{OWN_CLIENT}", "name": "x"}),
        ("update_client", {"client_id": f"{OWN_CLIENT}#a", "name": "x"}),
        ("create_client_secret", {"client_id": f"%6D{OWN_CLIENT[1:]}"}),
        ("delete_client_secret", {"client_id": "c-kite", "secret_id": f"../../{OWN_CLIENT}"}),
        ("delete_user_passkey", {"user_id": "bob", "passkey_id": f"../../{ALICE}"}),
        ("get_client", {"client_id": "../../application-configuration/all"}),
        ("get_client", {"client_id": ".."}),
        ("set_group_members", {"group_id": "files", "users": ["../x"]}),
    ],
)
async def test_path_tricks(server, fake, tool, args):
    mcp, pol = server
    res = await call(mcp, tool, **args)
    assert res.is_error and "Invalid" in text(res), text(res)
    assert OWN_CLIENT in fake.clients and ALICE in fake.users
    assert pol.r.store.pending_count() == 0


# 3) Email/name of protected accounts only with approval; unresolvable protected accounts = blocked
@pytest.mark.parametrize(
    "args",
    [{"display_name": ""}, {"first_name": "X"}, {"locale": "de"}, {"email_verified": True}, {"username": "Alice"}],
)
async def test_protected_user_any_field_needs_approval(server, fake, args):
    """Retest 2026-11-19: update_user(display_name="") on your own account ran without approval."""
    mcp, _ = server
    before = dict(fake.users[ALICE])
    res = await call(mcp, "update_user", user_id=ALICE, **args)
    assert res.structured_content["approval"] == "pending", text(res)
    assert fake.users[ALICE] == before


async def test_update_user_returns_groups(server):
    mcp, _ = server
    res = await call(mcp, "update_user", user_id="bob", display_name="Bobby")
    assert not res.is_error
    assert res.structured_content["groups"] == []  # bob is in no group
    res = await call(mcp, "update_user", user_id="bob", first_name="B")
    assert res.structured_content["displayName"] == "Bobby"


async def test_protected_email_escalates(server, fake):
    mcp, _ = server
    res = await call(mcp, "update_user", user_id="alice", email="evil@example.test")
    assert res.structured_content["approval"] == "pending"
    assert fake.users[ALICE]["email"] == "a@example.test"
    res = await call(mcp, "update_user", user_id="bob", email="bob@example.test")
    assert not res.is_error


async def test_protected_users_fail_closed(server, cfg):
    mcp, pol = server
    object.__setattr__(cfg, "protected_users", ["doesnotexist"])
    res = await call(mcp, "delete_user", user_id="bob")
    assert res.is_error and "PIDMCP_PROTECTED_USERS" in text(res)


# 4) create_client: foreign domains, no consent, public, no PKCE -> approval
@pytest.mark.parametrize(
    "extra",
    [
        {"callback_urls": ["https://evil.example/cb"]},
        {"callback_urls": ["http://app.apps.example.com/cb"]},
        {"callback_urls": ["https://x.apps.example.com.evil.example/cb"]},
        {"callback_urls": ["https://ok.apps.example.com/cb"], "skip_consent": True},
        {"callback_urls": ["https://ok.apps.example.com/cb"], "is_public": True},
        {"callback_urls": ["https://ok.apps.example.com/cb"], "pkce": False},
        {"callback_urls": ["https://ok.apps.example.com/cb"], "backchannel_logout_url": "https://evil.example/bc"},
    ],
)
async def test_create_client_escalation(server, fake, extra):
    mcp, _ = server
    before = len(fake.clients)
    res = await call(mcp, "create_client", name="New", **extra)
    assert res.structured_content["approval"] == "pending", text(res)
    assert len(fake.clients) == before


@pytest.mark.parametrize(
    "args", [{"skip_consent": True}, {"pkce": False}, {"requires_reauthentication": False}]
)
async def test_update_client_escalation(server, args):
    mcp, _ = server
    res = await call(mcp, "update_client", client_id="c-kite", **args)
    assert res.structured_content["approval"] == "pending"


# 5) Display names are no longer resolved
async def test_no_friendly_name(server, fake):
    mcp, _ = server
    fake.groups["g-lock"] = {"id": "g-lock", "name": "aaa", "friendlyName": "admins", "customClaims": [], "users": []}
    res = await call(mcp, "create_client", name="X", callback_urls=["https://x.apps.example.com/cb"], allowed_groups=["Admin"])
    assert res.is_error
    res = await call(mcp, "create_client", name="X", callback_urls=["https://x.apps.example.com/cb"])
    cid = res.structured_content["client_id"]
    assert fake.clients[cid]["allowedGroups"] == [ADMINS]


# 6) Claims of protected targets, groups claim as a string
async def test_custom_claims_protected(server):
    mcp, _ = server
    res = await call(mcp, "set_custom_claims", target="group", target_id="admins", claims={"role": "x"})
    assert res.structured_content["approval"] == "pending"
    res = await call(mcp, "set_custom_claims", target="user", target_id="alice", claims={"role": "x"})
    assert res.structured_content["approval"] == "pending"


async def test_groups_claim_must_be_list(server, claims):
    mcp, _ = server
    claims["groups"] = "admins"
    res = await call(mcp, "list_clients")
    assert res.is_error and "Access denied" in text(res)


async def test_group_side_door_to_own_client(server):
    mcp, _ = server
    res = await call(mcp, "set_group_allowed_clients", group_id="files", client_ids=[OWN_CLIENT])
    assert res.is_error and "protected" in text(res)


# 7) No trusted domains configured: every new client needs approval
async def test_no_trusted_domains_means_approval(server, cfg, fake):
    mcp, _ = server
    object.__setattr__(cfg, "trusted_callback_domains", [])
    before = len(fake.clients)
    res = await call(mcp, "create_client", name="New", callback_urls=["https://ok.apps.example.com/cb"])
    assert res.structured_content["approval"] == "pending", text(res)
    assert "none configured" in res.structured_content["reason"]
    assert len(fake.clients) == before
