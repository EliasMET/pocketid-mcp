"""Entry point: FastMCP server with an OIDC proxy to Pocket ID, tools, guard middleware and web UI."""

from __future__ import annotations

import logging
import os

from fastmcp import FastMCP
from fastmcp.server.auth.oidc_proxy import OIDCProxy
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware

from . import runtime
from .config import Config
from .pocketid import PocketID
from .policy import GuardMiddleware, Policy
from .store import Store
from .tools import load_all
from .web import register_web

CLAUDE_REDIRECTS = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
    "http://localhost:*",
    "http://127.0.0.1:*",
]

INSTRUCTIONS = """Administration of Pocket ID (OpenID Connect provider): OIDC clients, users, groups and claims.
Rules:
- Always restrict new clients to groups and keep PKCE enabled if the app supports it.
- Some tools require approval: they return a link. Give the user the link and call approval_status after they
  confirm. Never try to bypass an approval. Withdraw requests that are wrong or no longer needed with
  withdraw_approval (list_my_approvals shows your open requests).
- Client secrets and one-time links are confidential: only put them where the user asks for them.
- This server's own client, protected groups and your own account are locked."""


def redirect_patterns(cfg: Config) -> list[str] | None:
    """Allowed redirects for MCP clients. None = any client (ChatGPT, Cursor, …); only unsafe schemes are blocked."""
    if cfg.allow_any_redirect:
        logging.getLogger("pocketid_mcp").warning(
            "PIDMCP_ALLOW_ANY_REDIRECT is on: any MCP client may register (protection: consent, passkey, group)"
        )
        return None
    return CLAUDE_REDIRECTS + cfg.extra_redirect_uris


def build_mcp(cfg: Config, auth: object | None = None, transport=None) -> tuple[FastMCP, Policy]:
    store = Store(cfg.data_dir / "pocketid-mcp.sqlite3")
    api = PocketID(cfg.api_url, cfg.api_key, transport=transport)
    runtime.R = runtime.Runtime(cfg=cfg, api=api, store=store)

    if auth == "oidc":
        auth = OIDCProxy(
            config_url=f"{cfg.oidc_issuer}/.well-known/openid-configuration",
            client_id=cfg.oidc_client_id,
            client_secret=cfg.oidc_client_secret,
            base_url=cfg.public_url,
            redirect_path="/auth/callback",
            verify_id_token=True,
            required_scopes=["openid", "profile", "email", "groups"],
            allowed_client_redirect_uris=redirect_patterns(cfg),
            jwt_signing_key=cfg.jwt_signing_key,
            require_authorization_consent=True,
            # Pocket ID checks "resource" (RFC 8707) against registered APIs and rejects unknown ones
            # ("The 'resource' or 'scope' parameter is invalid"). The MCP server issues its own tokens and
            # verifies the ID token (aud = own client ID) – the parameter is not needed upstream.
            forward_resource=False,
        )

    specs = load_all()
    policy = Policy(runtime.R, specs)
    mcp = FastMCP(
        name="Pocket ID",
        instructions=INSTRUCTIONS,
        auth=auth,  # type: ignore[arg-type]
        middleware=[GuardMiddleware(policy)],
        mask_error_details=True,
        strict_input_validation=True,
    )
    for spec in specs.values():
        mcp.tool(spec.fn, name=spec.name)

    register_web(mcp, policy)
    return mcp, policy


def build_app(cfg: Config | None = None):
    cfg = cfg or Config.from_env()
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(message)s")
    mcp, policy = build_mcp(cfg, auth="oidc")
    app = mcp.http_app(
        path="/mcp",
        middleware=[
            Middleware(
                SessionMiddleware,
                secret_key=cfg.session_key,
                session_cookie="pidmcp_session",
                max_age=cfg.session_hours * 3600,
                same_site="lax",
                https_only=cfg.public_url.startswith("https://"),
            )
        ],
    )
    app.state.mcp = mcp
    app.state.policy = policy
    return app


def main() -> None:
    import uvicorn

    uvicorn.run(
        build_app(),
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "8000")),
        proxy_headers=True,
        forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "*"),
        server_header=False,
    )


if __name__ == "__main__":
    main()
