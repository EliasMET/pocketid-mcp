#!/usr/bin/env python3
"""Einmalig auf dem mt-server: Pocket-ID-Client „Pocket-ID-MCP“ anlegen und in die .env schreiben.

    ssh mt-server 'python3 -' < deploy/setup_client.py

Liest POCKETID_API_KEY aus /DATA/AppData/pocketid-mcp/.env, spricht Pocket ID direkt im LAN an
(http://127.0.0.1:93, nicht über Cloudflare) und gibt keine Secrets aus.
- legt den Client an (vertraulich, PKCE, nur akadmins, Zustimmungsseite an)
- schreibt Client-ID und Secret in die .env (in place) und nach _secrets/pocketid-mcp-oidc.txt (600)
- trägt die ID des Schlüssel-Besitzers als geschütztes Konto ein (PIDMCP_PROTECTED_USERS)
"""

import json
import os
import re
import sys
import urllib.error
import urllib.request

ENV = "/DATA/AppData/pocketid-mcp/.env"
SECRETS = "/DATA/AppData/_secrets/pocketid-mcp-oidc.txt"
API = "http://127.0.0.1:93/api"
PUBLIC = "https://pocketid-mcp.trophyhub.me"
NAME = "Pocket-ID-MCP"


def read_env() -> dict:
    out = {}
    with open(ENV) as fh:
        for line in fh:
            m = re.match(r"^([A-Z_]+)=(.*)$", line.rstrip("\n"))
            if m:
                out[m[1]] = m[2]
    return out


def set_env(updates: dict) -> None:
    with open(ENV, "r+") as fh:  # in place, gleiche Inode
        lines = fh.read().split("\n")
        for key, val in updates.items():
            for i, line in enumerate(lines):
                if line.startswith(key + "="):
                    lines[i] = f"{key}={val}"
                    break
            else:
                lines.append(f"{key}={val}")
        fh.seek(0)
        fh.write("\n".join(lines))
        fh.truncate()


def call(method: str, path: str, key: str, body=None):
    req = urllib.request.Request(
        API + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"X-API-Key": key, "Content-Type": "application/json", "User-Agent": "pocketid-mcp-setup/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        sys.exit(f"Pocket ID {method} {path}: {exc.code} {exc.read()[:200]!r}")


env = read_env()
key = env.get("POCKETID_API_KEY", "")
if not key:
    sys.exit("POCKETID_API_KEY fehlt in der .env")
if env.get("PIDMCP_OIDC_CLIENT_ID"):
    sys.exit("PIDMCP_OIDC_CLIENT_ID ist schon gesetzt – nichts zu tun")

me = call("GET", "/users/me", key)
print(f"Schlüssel gehört: {me['username']} (Admin: {me.get('isAdmin')})")

existing = call("GET", "/oidc/clients?pagination[limit]=100&search=" + urllib.request.quote(NAME), key)
if any(c["name"] == NAME for c in existing.get("data", [])):
    sys.exit(f"Ein Client „{NAME}“ gibt es schon – bitte prüfen")

groups = call("GET", "/user-groups?pagination[limit]=100", key)["data"]
admins = [g for g in groups if g["name"] == "akadmins"]
if len(admins) != 1:
    sys.exit("Gruppe akadmins nicht eindeutig gefunden")

created = call(
    "POST",
    "/oidc/clients",
    key,
    {
        "name": NAME,
        "description": "MCP-Zugang für Claude zur Pocket-ID-Verwaltung",
        "callbackURLs": [f"{PUBLIC}/auth/callback", f"{PUBLIC}/ui/callback"],
        "logoutCallbackURLs": [],
        "backchannelLogoutURL": "",
        "isPublic": False,
        "pkceEnabled": True,
        "requiresReauthentication": False,
        "requiresPushedAuthorizationRequests": False,
        "skipConsent": False,
        "credentials": {"federatedIdentities": []},
        "launchURL": PUBLIC,
        "hasLogo": False,
        "hasDarkLogo": False,
        "isGroupRestricted": True,
    },
)
cid = created["id"]
secret = (created.get("createdSecret") or {}).get("secret")
if not secret:
    secret = call("POST", f"/oidc/clients/{cid}/secrets", key, {})["secret"]
call("PUT", f"/oidc/clients/{cid}/allowed-user-groups", key, {"userGroupIds": [admins[0]["id"]]})

old = os.umask(0o077)
with open(SECRETS, "w") as fh:
    fh.write(f"# Pocket-ID-Client {NAME} (angelegt per API)\nclient_id={cid}\nclient_secret={secret}\n")
os.chmod(SECRETS, 0o600)
os.umask(old)
set_env({"PIDMCP_OIDC_CLIENT_ID": cid, "PIDMCP_OIDC_CLIENT_SECRET": secret, "PIDMCP_PROTECTED_USERS": me["id"]})

check = call("GET", f"/oidc/clients/{cid}", key)
print(
    f"Client angelegt: {check['name']}, Callbacks {check['callbackURLs']}, PKCE {check['pkceEnabled']}, "
    f"Zustimmung übersprungen {check['skipConsent']}, Gruppen {[g['name'] for g in check['allowedUserGroups']]}"
)
print("Client-ID, Secret und geschütztes Konto stehen in der .env und in _secrets/pocketid-mcp-oidc.txt")
