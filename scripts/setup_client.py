#!/usr/bin/env python3
"""Create the Pocket ID OIDC client for pocketid-mcp and write its credentials into your .env.

    python3 scripts/setup_client.py [path/to/.env]

Only needs the Python standard library. Reads from the .env file (environment variables override it):
PIDMCP_PUBLIC_URL, PIDMCP_OIDC_ISSUER or POCKETID_API_URL, POCKETID_API_KEY, PIDMCP_ALLOWED_GROUPS.

- creates a confidential client with PKCE and the consent screen enabled, restricted to the allowed groups
- writes PIDMCP_OIDC_CLIENT_ID and PIDMCP_OIDC_CLIENT_SECRET into the .env (in place)
- adds the API key owner's user ID to PIDMCP_PROTECTED_USERS if that is empty
Secrets are never printed.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

NAME = "pocketid-mcp"


def read_env(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    with open(path) as fh:
        for line in fh:
            m = re.match(r"^\s*([A-Z_][A-Z0-9_]*)=(.*)$", line.rstrip("\n"))
            if m:
                out[m[1]] = m[2].strip().strip('"').strip("'")
    return out


def set_env(path: str, updates: dict[str, str]) -> None:
    with open(path, "r+") as fh:  # in place, keeps inode and permissions
        lines = fh.read().split("\n")
        for key, val in updates.items():
            for i, line in enumerate(lines):
                if re.match(rf"^\s*#?\s*{key}=", line):
                    lines[i] = f"{key}={val}"
                    break
            else:
                lines.append(f"{key}={val}")
        fh.seek(0)
        fh.write("\n".join(lines))
        fh.truncate()


def main() -> None:
    env_path = sys.argv[1] if len(sys.argv) > 1 else ".env"
    if not os.path.exists(env_path):
        sys.exit(f"{env_path} not found – copy .env.example first")
    env = read_env(env_path) | {k: v for k, v in os.environ.items() if k.startswith(("PIDMCP_", "POCKETID_"))}

    def need(key: str) -> str:
        if not env.get(key):
            sys.exit(f"{key} is missing in {env_path}")
        return env[key]

    public = need("PIDMCP_PUBLIC_URL").rstrip("/")
    api = (env.get("POCKETID_API_URL") or need("PIDMCP_OIDC_ISSUER")).rstrip("/") + "/api"
    key = need("POCKETID_API_KEY")
    groups_wanted = [g.strip() for g in need("PIDMCP_ALLOWED_GROUPS").split(",") if g.strip()]
    if env.get("PIDMCP_OIDC_CLIENT_ID"):
        sys.exit("PIDMCP_OIDC_CLIENT_ID is already set – nothing to do")

    def call(method: str, path: str, body: object = None) -> object:
        req = urllib.request.Request(
            api + path,
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"X-API-Key": key, "Content-Type": "application/json", "User-Agent": "pocketid-mcp-setup"},
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            sys.exit(f"Pocket ID {method} {path}: {exc.code} {exc.read()[:200]!r}")
        except urllib.error.URLError as exc:
            sys.exit(f"Pocket ID not reachable at {api}: {exc.reason}")

    me = call("GET", "/users/me")
    print(f"API key belongs to: {me['username']} (admin: {me.get('isAdmin')})")

    existing = call("GET", "/oidc/clients?pagination[limit]=100&search=" + urllib.parse.quote(NAME))
    if any(c["name"] == NAME for c in existing.get("data", [])):
        sys.exit(f"A client named “{NAME}” already exists – check it in Pocket ID")

    groups = call("GET", "/user-groups?pagination[limit]=100")["data"]
    group_ids = []
    for name in groups_wanted:
        found = [g for g in groups if g["name"] == name]
        if len(found) != 1:
            sys.exit(f"Group “{name}” not found (use the technical name, not the display name)")
        group_ids.append(found[0]["id"])

    created = call(
        "POST",
        "/oidc/clients",
        {
            "name": NAME,
            "description": "MCP access for AI assistants to administer Pocket ID",
            "callbackURLs": [f"{public}/auth/callback", f"{public}/ui/callback"],
            "logoutCallbackURLs": [],
            "backchannelLogoutURL": "",
            "isPublic": False,
            "pkceEnabled": True,
            "requiresReauthentication": False,
            "requiresPushedAuthorizationRequests": False,
            "skipConsent": False,
            "credentials": {"federatedIdentities": []},
            "launchURL": public,
            "hasLogo": False,
            "hasDarkLogo": False,
            "isGroupRestricted": True,
        },
    )
    cid = created["id"]
    secret = (created.get("createdSecret") or {}).get("secret")
    if not secret:
        secret = call("POST", f"/oidc/clients/{cid}/secrets", {})["secret"]
    call("PUT", f"/oidc/clients/{cid}/allowed-user-groups", {"userGroupIds": group_ids})

    updates = {"PIDMCP_OIDC_CLIENT_ID": cid, "PIDMCP_OIDC_CLIENT_SECRET": secret}
    if not env.get("PIDMCP_PROTECTED_USERS"):
        updates["PIDMCP_PROTECTED_USERS"] = me["id"]
    set_env(env_path, updates)

    check = call("GET", f"/oidc/clients/{cid}")
    print(
        f"Created client “{check['name']}”: callbacks {check['callbackURLs']}, PKCE {check['pkceEnabled']}, "
        f"groups {[g['name'] for g in check.get('allowedUserGroups') or []]}"
    )
    print(f"Wrote {', '.join(updates)} to {env_path}")


if __name__ == "__main__":
    main()
