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


def login(client, cfg, csrf="tok"):
    import time

    data = {"user": {"sub": "u-elias", "name": "elias", "login_at": time.time()}, "csrf": csrf}
    raw = base64.b64encode(json.dumps(data).encode())
    client.cookies.set("pidmcp_session", TimestampSigner(cfg.session_key).sign(raw).decode())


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
