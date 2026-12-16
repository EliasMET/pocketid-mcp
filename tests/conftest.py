from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

import httpx
import pytest
from fastmcp.server.auth.auth import AccessToken

from app import policy as policy_mod
from app.config import Config
from app.main import build_mcp

OWN_CLIENT = "mcp-own-client"
ELIAS = "u-elias"
ADMINS = "g-admins"


class FakePocketID:
    """Kleiner In-Memory-Nachbau der benötigten Pocket-ID-Routen (API von Pocket ID v3: Verwaltung unter /api/admin)."""

    def __init__(self):
        self.groups = {
            ADMINS: {"id": ADMINS, "name": "akadmins", "friendlyName": "Admin", "customClaims": [], "users": [ELIAS]},
            "g-dateien": {"id": "g-dateien", "name": "dateien", "friendlyName": "Dateien", "customClaims": [], "users": []},
        }
        self.users = {
            ELIAS: {"id": ELIAS, "username": "elias", "email": "e@example.test", "emailVerified": True,
                    "firstName": "E", "lastName": "", "displayName": "Elias", "isAdmin": True,
                    "disabled": False, "customClaims": [], "locale": None},
            "u-bob": {"id": "u-bob", "username": "bob", "email": None, "emailVerified": False, "firstName": "Bob",
                      "lastName": "", "displayName": "Bob", "isAdmin": False, "disabled": False,
                      "customClaims": [], "locale": None},
        }
        self.clients = {
            OWN_CLIENT: self._client(OWN_CLIENT, "Pocket-ID-MCP", [ADMINS]),
            "c-kite": self._client("c-kite", "Kite", [ADMINS]),
        }
        self.calls: list[tuple[str, str, object]] = []

    @staticmethod
    def _client(cid, name, groups):
        return {"id": cid, "name": name, "description": "", "callbackURLs": ["https://x.test/cb"],
                "logoutCallbackURLs": [], "backchannelLogoutURL": "", "isPublic": False, "pkceEnabled": True,
                "skipConsent": False, "isGroupRestricted": True, "hasLogo": False, "hasDarkLogo": False,
                "credentials": {"secrets": []}, "allowedGroups": list(groups)}

    def _user_out(self, u):
        return u | {"userGroups": [self._group_min(g) for g in self.groups.values() if u["id"] in g["users"]]}

    def _group_min(self, g):
        return {"id": g["id"], "name": g["name"], "friendlyName": g["friendlyName"], "userCount": len(g["users"])}

    def _client_out(self, c):
        return {k: v for k, v in c.items() if k != "allowedGroups"} | {
            "allowedUserGroups": [self._group_min(self.groups[g]) for g in c["allowedGroups"] if g in self.groups]
        }

    @staticmethod
    def _page(items):
        return {"data": items, "pagination": {"totalPages": 1, "totalItems": len(items), "currentPage": 1, "itemsPerPage": 100}}

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["X-API-Key"] == "test-key"
        path = request.url.path.removeprefix("/api")
        # v3: Verwaltung liegt unter /admin (außer /api-keys); alte v2-Pfade gibt es nicht mehr
        if path != "/api-keys":
            if not path.startswith("/admin/"):
                return httpx.Response(404, json={"title": "Not Found", "status": 404, "detail": f"no route {path}"})
            path = path.removeprefix("/admin")
        method = request.method
        body = json.loads(request.content) if request.content and request.headers.get("content-type", "").startswith("application/json") else None
        self.calls.append((method, path, body))
        search = request.url.params.get("search")

        def ok(data, status=200):
            return httpx.Response(status, json=data)

        if path == "/users" and method == "GET":
            us = [self._user_out(u) for u in self.users.values() if not search or search in u["username"] or search == u["id"]]
            return ok(self._page(us))
        if path == "/users" and method == "POST":
            uid = str(uuid.uuid4())
            u = {k: body.get(k) for k in ("username", "email", "emailVerified", "firstName", "lastName", "displayName", "isAdmin", "disabled", "locale")}
            u |= {"id": uid, "customClaims": []}
            self.users[uid] = u
            for g in body.get("userGroupIds") or []:
                self.groups[g]["users"].append(uid)
            return ok(self._user_out(u), 201)
        if m := re.fullmatch(r"/users/([^/]+)", path):
            uid = m[1]
            if uid not in self.users:
                return ok({"error": "not found"}, 404)
            if method == "GET":
                return ok(self._user_out(self.users[uid]))
            if method == "PATCH":
                self.users[uid].update(body)
                return ok(self.users[uid] | {"userGroups": []})  # wie Pocket ID: ohne Gruppen
            if method == "DELETE":
                del self.users[uid]
                return httpx.Response(204)
        if (m := re.fullmatch(r"/users/([^/]+)/user-groups", path)) and method == "PUT":
            for g in self.groups.values():
                if m[1] in g["users"]:
                    g["users"].remove(m[1])
            for gid in body["userGroupIds"]:
                self.groups[gid]["users"].append(m[1])
            return ok(self._user_out(self.users[m[1]]))
        if (m := re.fullmatch(r"/users/([^/]+)/one-time-access-token", path)) and method == "POST":
            return ok({"token": "SECRETTOKEN123"}, 201)
        if path == "/user-groups" and method == "GET":
            return ok(self._page([self._group_min(g) for g in self.groups.values()]))
        if path == "/user-groups" and method == "POST":
            gid = "g-" + body["name"]
            self.groups[gid] = {"id": gid, "customClaims": [], "users": [], **body}
            return ok(self.groups[gid], 201)
        if m := re.fullmatch(r"/user-groups/([^/]+)", path):
            g = self.groups[m[1]]
            if method == "GET":
                allowed = [{"id": c["id"], "name": c["name"]} for c in self.clients.values() if m[1] in c["allowedGroups"]]
                return ok(g | {"users": [self.users[u] for u in g["users"]], "allowedClients": allowed})
            if method == "DELETE":
                del self.groups[m[1]]
                return httpx.Response(204)
            if method == "PATCH":
                g.update(body)
                return ok(g)
        if (m := re.fullmatch(r"/user-groups/([^/]+)/users", path)) and method == "PUT":
            self.groups[m[1]]["users"] = list(body["userIds"])
            return ok(self.groups[m[1]])
        if (m := re.fullmatch(r"/user-groups/([^/]+)/allowed-clients", path)) and method == "PUT":
            for c in self.clients.values():
                if m[1] in c["allowedGroups"] and c["id"] not in body["clientIds"]:
                    c["allowedGroups"].remove(m[1])
            for cid in body["clientIds"]:
                if m[1] not in self.clients[cid]["allowedGroups"]:
                    self.clients[cid]["allowedGroups"].append(m[1])
            return ok(self.groups[m[1]])
        if path == "/clients" and method == "GET":
            return ok(self._page([self._client_out(c) for c in self.clients.values()]))
        if path == "/clients" and method == "POST":
            cid = body.get("id") or str(uuid.uuid4())
            c = self._client(cid, body["name"], [])
            c.update({k: v for k, v in body.items() if k != "id"})
            self.clients[cid] = c
            out = self._client_out(c)
            if not body["isPublic"]:
                out["createdSecret"] = {"id": "s1", "secret": "SUPERSECRETVALUE"}
            return ok(out, 201)
        if m := re.fullmatch(r"/clients/([^/]+)", path):
            if m[1] not in self.clients:
                return ok({"error": "not found"}, 404)
            c = self.clients[m[1]]
            if method == "GET":
                return ok(self._client_out(c))
            if method == "PATCH":  # JSON Merge Patch: nur die gesendeten Felder ändern sich
                c.update({k: v for k, v in body.items() if k not in ("logoUrl", "darkLogoUrl")})
                if body.get("isGroupRestricted") is False:
                    c["allowedGroups"] = []
                return ok(self._client_out(c))
            if method == "DELETE":
                del self.clients[m[1]]
                return httpx.Response(204)
        if (m := re.fullmatch(r"/clients/([^/]+)/allowed-user-groups", path)) and method == "PUT":
            self.clients[m[1]]["allowedGroups"] = list(body["userGroupIds"])
            return ok(self._client_out(self.clients[m[1]]))
        if (m := re.fullmatch(r"/clients/([^/]+)/secrets", path)) and method == "POST":
            return ok({"id": "s2", "secret": "ANOTHERSECRET999"}, 201)
        if path == "/api-keys" and method == "GET":
            return ok(self._page([{"id": "k1", "name": "pocketid-mcp", "expiresAt": "2027-11-19T00:00:00Z"}]))
        return ok({"error": f"unbekannt {method} {path}"}, 404)


@pytest.fixture
def fake() -> FakePocketID:
    return FakePocketID()


@pytest.fixture
def cfg(tmp_path: Path) -> Config:
    return Config(
        public_url="https://pocketid-mcp.example.test",
        oidc_issuer="https://auth.example.test",
        oidc_client_id=OWN_CLIENT,
        oidc_client_secret="x",
        api_url="http://pocketid.test",
        api_key="test-key",
        api_key_name="pocketid-mcp",
        pocketid_public_url="https://auth.example.test",
        secret="s" * 40,
        allowed_groups=["akadmins"],
        protected_groups=["akadmins"],
        protected_users=[],
        data_dir=tmp_path,
    )


@pytest.fixture
def claims() -> dict:
    return {"sub": ELIAS, "preferred_username": "elias", "groups": ["akadmins"]}


@pytest.fixture
def server(cfg, fake, claims, monkeypatch):
    monkeypatch.setattr(
        policy_mod,
        "get_access_token",
        lambda: AccessToken(token="t", client_id="claude", scopes=[], claims=claims),
    )
    mcp, pol = build_mcp(cfg, auth=None, transport=httpx.MockTransport(fake.handler))
    return mcp, pol
