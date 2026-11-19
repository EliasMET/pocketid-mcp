from __future__ import annotations

import base64
import json

import httpx
import pytest
from itsdangerous import TimestampSigner
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.testclient import TestClient

from app.main import build_mcp

ORIGIN = "https://pocketid-mcp.example.test"


@pytest.fixture
def web(cfg, fake, server):
    mcp, pol = server
    app = mcp.http_app(
        path="/mcp",
        middleware=[Middleware(SessionMiddleware, secret_key=cfg.session_key, session_cookie="pidmcp_session")],
    )
    client = TestClient(app, base_url=ORIGIN, follow_redirects=False)
    return client, cfg, pol


def login(client, cfg, csrf="tok", pol=None, auth_age=0):
    import time

    from app import runtime

    store = (pol.r if pol else runtime.R).store
    sid = store.create_session("u-elias", "elias", time.time() - auth_age, cfg.session_hours)
    data = {"sid": sid, "csrf": csrf}
    raw = base64.b64encode(json.dumps(data).encode())
    client.cookies.set("pidmcp_session", TimestampSigner(cfg.session_key).sign(raw).decode())
    return sid


def test_pages_need_login(web):
    client, cfg, _ = web
    for path in ("/freigaben", "/werkzeuge", "/audit", "/status"):
        r = client.get(path)
        assert r.status_code == 303 and r.headers["location"] == "/login", path
    r = client.post("/werkzeuge", data={"csrf": "x", "stage_list_users": "aus"})
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_pages_render_logged_in(web):
    client, cfg, _ = web
    login(client, cfg)
    for path in ("/freigaben", "/werkzeuge", "/audit", "/status"):
        r = client.get(path)
        assert r.status_code == 200, path
        assert "default-src 'none'" in r.headers["content-security-policy"]
        assert "form-action 'self' https://auth.example.test;" in r.headers["content-security-policy"]
    assert "noch" in client.get("/status").text  # Ablauf des API-Schlüssels


def test_csrf_required(web):
    client, cfg, pol = web
    login(client, cfg, csrf="richtig")
    r = client.post("/werkzeuge", data={"csrf": "falsch", "stage_list_users": "aus"})
    assert "CSRF" in r.text
    assert pol.stage("list_users") == "frei"
    r = client.post("/werkzeuge", data={"csrf": "richtig", "stage_list_users": "aus"}, headers={"origin": "https://evil.test"})
    assert "Herkunft" in r.text
    r = client.post("/werkzeuge", data={"csrf": "richtig", "stage_list_users": "aus"}, headers={"origin": ORIGIN})
    assert r.status_code == 303
    assert pol.stage("list_users") == "aus"


def test_approve_via_web(web, fake):
    client, cfg, pol = web
    login(client, cfg, csrf="c")
    approval_id = pol.r.store.create_approval("delete_client", {"client_id": "c-kite"}, "elias", "u-elias", 15)
    page = client.get(f"/freigaben/{approval_id}")
    assert page.status_code == 200 and "Kite" in page.text  # aktueller Stand des Ziels
    r = client.post(f"/freigaben/{approval_id}", data={"csrf": "c", "action": "approve"})
    assert r.status_code == 303
    assert "c-kite" not in fake.clients
    assert pol.r.store.get_approval(approval_id)["status"] == "erledigt"


def test_healthz(web):
    client, _, _ = web
    r = client.get("/healthz")
    assert r.json() == {"ok": True, "pocketid_api": "ok"}


def test_approve_needs_fresh_passkey(web, fake):
    client, cfg, pol = web
    login(client, cfg, csrf="c", auth_age=3600)
    approval_id = pol.r.store.create_approval("delete_client", {"client_id": "c-kite"}, "elias", "u-elias", 15)
    assert "Mit Passkey bestätigen" in client.get(f"/freigaben/{approval_id}").text
    r = client.post(f"/freigaben/{approval_id}", data={"csrf": "c", "action": "approve"})
    assert r.status_code == 303 and r.headers["location"] == "/login?reauth=1"
    assert "c-kite" in fake.clients
    assert pol.r.store.get_approval(approval_id)["status"] == "ausstehend"


def test_logout_kills_session(web):
    client, cfg, pol = web
    sid = login(client, cfg, csrf="c")
    cookie = client.cookies.get("pidmcp_session")
    assert client.get("/audit").status_code == 200
    client.post("/logout", data={"csrf": "c"}, headers={"origin": ORIGIN})
    assert pol.r.store.get_session(sid, 8) is None
    client.cookies.set("pidmcp_session", cookie)  # altes Cookie wiederverwenden
    assert client.get("/audit").status_code == 303


def test_redirect_patterns(cfg):
    from fastmcp.server.auth.redirect_validation import validate_redirect_uri

    from app.main import redirect_patterns

    chatgpt = "https://chatgpt.com/connector_platform_oauth_redirect"
    pats = redirect_patterns(cfg)
    assert validate_redirect_uri("https://claude.ai/api/mcp/auth_callback", pats)
    assert not validate_redirect_uri(chatgpt, pats)
    object.__setattr__(cfg, "allow_any_redirect", True)
    pats = redirect_patterns(cfg)
    assert pats is None
    assert validate_redirect_uri(chatgpt, pats)
    assert not validate_redirect_uri("javascript://x", pats)
