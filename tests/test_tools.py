from __future__ import annotations

import json

import pytest
from fastmcp import Client

from conftest import ADMINS, ELIAS, OWN_CLIENT

pytestmark = pytest.mark.asyncio


async def call(mcp, _tool, **args):
    async with Client(mcp) as c:
        return await c.call_tool(_tool, args, raise_on_error=False)


def text(res) -> str:
    return "\n".join(getattr(b, "text", "") for b in res.content)


async def test_tool_list_and_annotations(server):
    mcp, pol = server
    async with Client(mcp) as c:
        tools = {t.name: t for t in await c.list_tools()}
    assert len(tools) == len(pol.specs) == 30
    assert tools["list_clients"].annotations.read_only_hint is True
    assert tools["delete_client"].annotations.destructive_hint is True
    assert "Freigabe" in tools["delete_client"].description

    pol.r.store.set_stage("delete_user", "aus", "test")
    async with Client(mcp) as c:
        names = {t.name for t in await c.list_tools()}
    assert "delete_user" not in names
    res = await call(mcp, "delete_user", user_id="bob")
    assert res.is_error and "ausgeschaltet" in text(res)


async def test_read_is_free(server):
    mcp, _ = server
    res = await call(mcp, "list_clients")
    assert not res.is_error
    assert res.structured_content["count"] == 2


async def test_create_client_returns_secret_and_restricts(server, fake):
    mcp, pol = server
    res = await call(mcp, "create_client", name="Test", callback_urls=["https://test.trophyhub.me/cb"])
    assert not res.is_error, text(res)
    data = res.structured_content
    assert data["client_secret"] == "SUPERSECRETVALUE"
    assert fake.clients[data["client_id"]]["allowedGroups"] == [ADMINS]
    assert fake.clients[data["client_id"]]["isGroupRestricted"] is True
    # Secret steht nicht im Audit
    assert "SUPERSECRETVALUE" not in json.dumps(pol.r.store.list_audit())


async def test_create_client_requires_group(server):
    mcp, _ = server
    res = await call(mcp, "create_client", name="Offen", callback_urls=["https://t.test/cb"], allowed_groups=[])
    assert res.is_error


async def test_approval_flow(server, fake):
    mcp, pol = server
    res = await call(mcp, "delete_client", client_id="c-kite")
    assert not res.is_error
    approval_id = res.structured_content["id"]
    assert "/freigaben/" in res.structured_content["link"]
    assert "c-kite" in fake.clients  # noch nicht gelöscht

    status = await call(mcp, "freigabe_status", approval_id=approval_id)
    assert status.structured_content["status"] == "ausstehend"

    out = await pol.execute_approval(mcp, approval_id, "elias")
    assert out == {"ok": True}
    assert "c-kite" not in fake.clients

    status = await call(mcp, "freigabe_status", approval_id=approval_id)
    assert status.structured_content["status"] == "erledigt"
    assert status.structured_content["ergebnis"]["deleted"] == "c-kite"
    again = await call(mcp, "freigabe_status", approval_id=approval_id)
    assert again.structured_content["ergebnis"] == "wurde bereits abgeholt"

    # zweimal freigeben geht nicht
    with pytest.raises(Exception):
        await pol.execute_approval(mcp, approval_id, "elias")


async def test_approval_secret_result_wiped(server):
    mcp, pol = server
    res = await call(mcp, "create_client_secret", client_id="c-kite")
    approval_id = res.structured_content["id"]
    await pol.execute_approval(mcp, approval_id, "elias")
    status = await call(mcp, "freigabe_status", approval_id=approval_id)
    assert status.structured_content["ergebnis"]["client_secret"] == "ANOTHERSECRET999"
    assert pol.r.store.get_approval(approval_id)["result"] is None
    assert "ANOTHERSECRET999" not in json.dumps(pol.r.store.list_audit())


async def test_deny(server, fake):
    mcp, pol = server
    res = await call(mcp, "delete_user", user_id="bob")
    approval_id = res.structured_content["id"]
    assert pol.deny_approval(approval_id, "elias")
    with pytest.raises(Exception):
        await pol.execute_approval(mcp, approval_id, "elias")
    assert "u-bob" in fake.users


@pytest.mark.parametrize(
    "tool,args",
    [
        ("delete_client", {"client_id": OWN_CLIENT}),
        ("update_client", {"client_id": OWN_CLIENT, "name": "x"}),
        ("set_client_allowed_groups", {"client_id": OWN_CLIENT, "groups": []}),
        ("delete_group", {"group_id": "akadmins"}),
        ("update_group", {"group_id": ADMINS, "name": "weg"}),
        ("set_group_members", {"group_id": "akadmins", "users": ["bob"]}),
        ("delete_user", {"user_id": "elias"}),
        ("delete_user_passkey", {"user_id": ELIAS, "passkey_id": "p1"}),
        ("create_one_time_login", {"user_id": "elias"}),
        ("update_user", {"user_id": "elias", "disabled": True}),
        ("set_user_groups", {"user_id": "elias", "groups": ["dateien"]}),
    ],
)
async def test_protection(server, tool, args):
    mcp, pol = server
    res = await call(mcp, tool, **args)
    assert res.is_error, f"{tool} hätte abgelehnt werden müssen"
    assert "eschützt" in text(res), text(res)
    assert pol.r.store.pending_count() == 0


async def test_escalation_forces_approval(server, fake):
    mcp, _ = server
    res = await call(mcp, "update_user", user_id="bob", is_admin=True)
    assert res.structured_content["freigabe"] == "ausstehend"
    assert fake.users["u-bob"]["isAdmin"] is False

    res = await call(mcp, "update_client", client_id="c-kite", callback_urls=["https://evil.test/cb"])
    assert res.structured_content["freigabe"] == "ausstehend"

    res = await call(mcp, "create_user", username="neu", groups=["akadmins"])
    assert res.structured_content["freigabe"] == "ausstehend"

    # harmlose Änderung läuft direkt
    res = await call(mcp, "update_user", user_id="bob", display_name="Bobby")
    assert not res.is_error and res.structured_content["displayName"] == "Bobby"


async def test_update_client_keeps_groups(server, fake):
    mcp, _ = server
    res = await call(mcp, "update_client", client_id="c-kite", name="Kite 2")
    assert not res.is_error, text(res)
    assert fake.clients["c-kite"]["allowedGroups"] == [ADMINS]
    assert fake.clients["c-kite"]["name"] == "Kite 2"


async def test_update_client_sends_only_changes(server, fake):
    """v3: Änderungen per JSON Merge Patch, damit neue Felder (z. B. claimMappingPolicyId) unberührt bleiben."""
    mcp, _ = server
    res = await call(mcp, "update_client", client_id="c-kite", name="Kite 2", description="Notiz")
    assert not res.is_error, text(res)
    method, path, body = fake.calls[-1]
    assert (method, path, body) == ("PATCH", "/clients/c-kite", {"name": "Kite 2", "notes": "Notiz"})
    assert all(not p.startswith("/oidc/") for _, p, _ in fake.calls)


async def test_update_user_sends_only_changes(server, fake):
    mcp, _ = server
    res = await call(mcp, "update_user", user_id="u-bob", display_name="Bobby")
    assert not res.is_error, text(res)
    assert ("PATCH", "/users/u-bob", {"displayName": "Bobby"}) in fake.calls


async def test_wrong_group_denied(server, claims):
    mcp, _ = server
    claims["groups"] = ["dateien"]
    res = await call(mcp, "list_clients")
    assert res.is_error and "Kein Zugang" in text(res)


async def test_pause_blocks_writes(server):
    mcp, pol = server
    pol.r.store.set_setting("paused", "1")
    assert not (await call(mcp, "list_users")).is_error
    res = await call(mcp, "create_group", name="neu", friendly_name="Neu")
    assert res.is_error and "pausiert" in text(res)


async def test_one_time_login_link(server):
    mcp, pol = server
    res = await call(mcp, "create_one_time_login", user_id="bob", minutes=30)
    approval_id = res.structured_content["id"]
    await pol.execute_approval(mcp, approval_id, "elias")
    status = await call(mcp, "freigabe_status", approval_id=approval_id)
    assert status.structured_content["ergebnis"]["link"] == "https://auth.example.test/lc/SECRETTOKEN123"
    assert "SECRETTOKEN123" not in json.dumps(pol.r.store.list_audit())


async def test_approval_only_for_requester(server, claims):
    mcp, pol = server
    res = await call(mcp, "delete_user", user_id="bob")
    approval_id = res.structured_content["id"]
    claims["sub"] = "u-other"
    status = await call(mcp, "freigabe_status", approval_id=approval_id)
    assert status.is_error


async def test_withdraw_own_approval(server, fake, claims):
    mcp, pol = server
    res = await call(mcp, "delete_client", client_id="c-kite")
    aid = res.structured_content["id"]
    mine = await call(mcp, "meine_freigaben")
    assert [f["id"] for f in mine.structured_content["freigaben"]] == [aid]

    # fremde Anfrage: nicht zurückziehbar
    claims["sub"] = "u-other"
    assert (await call(mcp, "freigabe_zurueckziehen", approval_id=aid)).is_error
    claims["sub"] = ELIAS

    res = await call(mcp, "freigabe_zurueckziehen", approval_id=aid)
    assert res.structured_content["status"] == "zurückgezogen"
    assert pol.r.store.get_approval(aid)["status"] == "zurückgezogen"
    with pytest.raises(Exception):
        await pol.execute_approval(mcp, aid, "elias")
    assert "c-kite" in fake.clients
    assert (await call(mcp, "meine_freigaben")).structured_content["count"] == 0
    # zweites Zurückziehen geht nicht
    assert (await call(mcp, "freigabe_zurueckziehen", approval_id=aid)).is_error


async def test_withdraw_works_while_paused(server):
    mcp, pol = server
    res = await call(mcp, "delete_client", client_id="c-kite")
    pol.r.store.set_setting("paused", "1")
    res = await call(mcp, "freigabe_zurueckziehen", approval_id=res.structured_content["id"])
    assert not res.is_error
