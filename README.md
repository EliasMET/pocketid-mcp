# pocketid-mcp

A remote [MCP](https://modelcontextprotocol.io) server that lets AI assistants like Claude administer your
[Pocket ID](https://github.com/pocket-id/pocket-id) instance: OIDC clients, users, groups and custom claims.

You sign in through Pocket ID itself, and risky changes wait for **you to approve them in a browser with a
fresh passkey**. So an assistant with browser access cannot approve its own requests.

```
Claude / MCP client ──OAuth──▶ pocketid-mcp ──OIDC login──▶ Pocket ID
        │                          │
        └──── tool calls ─────────▶│──── admin API (X-API-Key) ──▶ Pocket ID
                                   │
                    risky call? ───┴──▶ approval link ──▶ you, in the web UI, with a fresh passkey
```

## Features

- **30 tools** for OIDC clients, users, passkeys, one-time login links, groups and custom claims
- **Remote server over Streamable HTTP** with OAuth: works in claude.ai, Claude Desktop, the mobile apps and
  Claude Code, and optionally in any other MCP client
- **Configurable stage per tool**: *allow*, *confirm*, *approval* or *off*
- **Approvals that cannot be bypassed**: certain changes always need approval, whatever stage is set
- **Protection list**: the server's own client, protected groups and protected accounts can never be broken
- **Audit log**, a **kill switch** that pauses all write tools, and an API key expiry display
- **Hardened by default**: strict input validation, no type coercion, IDs restricted and URL-encoded,
  server-side sessions, CSRF/origin checks, strict CSP, a read-only container running as non-root

## How it works

pocketid-mcp is an OAuth authorization server for MCP clients and an OIDC client of Pocket ID at the same time.
Pocket ID doesn't support dynamic client registration, so MCP clients register with pocketid-mcp, which forwards
the sign-in to Pocket ID and checks the `groups` claim of the ID token. Only members of `PIDMCP_ALLOWED_GROUPS`
get in. Admin API calls use a Pocket ID API key that only the server knows.

### Stages

| Stage | Effect |
|---|---|
| **Allow** | runs immediately |
| **Confirm** | runs immediately, but the tool is marked as destructive so MCP clients ask you before calling it |
| **Approval** | the server stores the call and returns a link; it only runs after you click *Approve* in the web UI. The client then fetches the result with `approval_status` |
| **Off** | tool is hidden and blocked |

Defaults: reading is *allow*. Creating and changing is *confirm*. Deleting, secrets, group and permission
changes, one-time links and removing passkeys are *approval*. You can change each tool in the web UI.

**Always requires approval**, regardless of stage:
- granting admin rights or disabling a user
- adding a user to a protected group
- any change to a protected account, and claims of protected accounts or groups
- new clients that are public, skip the consent screen, disable PKCE, or have callback/logout/launch URLs outside
  `PIDMCP_TRUSTED_CALLBACK_DOMAINS`
- loosening an existing client: callback/logout/launch URLs, public, consent, PKCE or re-authentication

**Never allowed** (protection list):
- touching the server's own OIDC client
- deleting, renaming or emptying protected groups
- deleting, disabling or demoting your own account or protected accounts, removing their passkeys, or creating
  one-time links for them

**Approving needs a fresh passkey sign-in** (at most 5 minutes old, `prompt=login`). Client secrets and
one-time links are returned to the MCP client but never written to the audit log. Approval results are deleted
once fetched, and after one day at the latest.

## Quick start

You need a running Pocket ID (v2), Docker, and a reverse proxy with TLS for a public hostname such as
`pocketid-mcp.example.com`.

1. **Create a group** in Pocket ID for the people who may use the server, e.g. `pocketid-admins`, and add yourself.
2. **Create an API key** in Pocket ID under *Settings → API keys*.
3. **Configure:**
   ```bash
   mkdir pocketid-mcp && cd pocketid-mcp
   curl -fsSLO https://raw.githubusercontent.com/EliasMET/pocketid-mcp/main/compose.yaml
   curl -fsSL -o .env https://raw.githubusercontent.com/EliasMET/pocketid-mcp/main/.env.example
   chmod 600 .env
   ```
   Fill in `PIDMCP_PUBLIC_URL`, `PIDMCP_OIDC_ISSUER`, `POCKETID_API_KEY`, `PIDMCP_ALLOWED_GROUPS` and
   `PIDMCP_SECRET` (`openssl rand -hex 32`).
4. **Create the OIDC client** for the server. Either run the setup script, which fills in the client ID and
   secret for you:
   ```bash
   curl -fsSLO https://raw.githubusercontent.com/EliasMET/pocketid-mcp/main/scripts/setup_client.py
   python3 setup_client.py .env
   ```
   or create it by hand: confidential, PKCE on, callback URLs `<PIDMCP_PUBLIC_URL>/auth/callback` and
   `<PIDMCP_PUBLIC_URL>/ui/callback`, restricted to your group.
5. **Start it:**
   ```bash
   mkdir -p data && sudo chown 1000:1000 data && chmod 700 data
   docker compose up -d
   ```
   Point your reverse proxy at `127.0.0.1:8000`, then open `https://pocketid-mcp.example.com` and sign in.

### Connect a client

- **claude.ai / Claude Desktop / mobile:** *Settings → Connectors → Add custom connector* with
  `https://pocketid-mcp.example.com/mcp`
- **Claude Code:** `claude mcp add --transport http pocketid https://pocketid-mcp.example.com/mcp`
- **Other MCP clients** (ChatGPT, Cursor, …): set `PIDMCP_ALLOW_ANY_REDIRECT=1`, or add the client's redirect
  URI to `PIDMCP_EXTRA_REDIRECT_URIS`

To disconnect everything, revoke the server's access under *My apps* in Pocket ID, or change `PIDMCP_SECRET`.

## Configuration

All settings are environment variables. See [`.env.example`](.env.example) for the full list with comments.

| Variable | Required | Description |
|---|---|---|
| `PIDMCP_PUBLIC_URL` | yes | Public HTTPS URL of this server |
| `PIDMCP_OIDC_ISSUER` | yes | Pocket ID issuer URL |
| `PIDMCP_OIDC_CLIENT_ID` / `_SECRET` | yes | OIDC client of this server in Pocket ID |
| `POCKETID_API_KEY` | yes | Pocket ID admin API key |
| `PIDMCP_SECRET` | yes | Master secret (≥ 32 chars) for JWT and session keys |
| `PIDMCP_ALLOWED_GROUPS` | yes | Groups whose members may use the server |
| `PIDMCP_PROTECTED_GROUPS` | | Groups that can't be deleted or emptied (default: the allowed groups) |
| `PIDMCP_PROTECTED_USERS` | | Accounts that can't be deleted, disabled or demoted (your own account always is) |
| `PIDMCP_TRUSTED_CALLBACK_DOMAINS` | | Domains new clients may use without approval (default: none) |
| `PIDMCP_ALLOW_ANY_REDIRECT` | | `1` lets any MCP client register (default: Claude and loopback only) |
| `POCKETID_API_URL` | | Internal Pocket ID URL for API calls (default: the issuer) |
| `PIDMCP_APPROVAL_MINUTES` | | How long approval requests stay valid (default: 15) |
| `FORWARDED_ALLOW_IPS` | | Reverse proxy IPs allowed to set `X-Forwarded-*` (default: `*`) |

## Tools

| Area | Tools |
|---|---|
| OIDC clients | `list_clients`, `get_client`, `create_client`, `update_client`, `set_client_logo`, `delete_client`, `create_client_secret`, `delete_client_secret`, `set_client_allowed_groups` |
| Users | `list_users`, `get_user`, `list_user_passkeys`, `create_user`, `update_user`, `delete_user`, `set_user_groups`, `create_one_time_login`, `delete_user_passkey` |
| Groups & claims | `list_groups`, `get_group`, `get_custom_claims`, `create_group`, `update_group`, `set_custom_claims`, `delete_group`, `set_group_members`, `set_group_allowed_clients` |
| System | `approval_status`, `list_my_approvals`, `withdraw_approval` (own pending requests only; always available, even when paused) |

## Development

```bash
uv venv --python 3.13 .venv
uv pip install --python .venv/bin/python --require-hashes -r requirements.txt
uv pip install --python .venv/bin/python -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Tests run against an in-memory fake of the Pocket ID API, so you don't need a real instance. To change
dependencies, edit `requirements.in`, then run
`uv pip compile --python-version 3.13 --generate-hashes requirements.in -o requirements.txt`.

Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues privately as
described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Not affiliated with the Pocket ID project.
