"""Configuration from environment variables."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field
from pathlib import Path


def _req(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Environment variable {name} is missing")
    return value


def _list(name: str, default: str = "") -> list[str]:
    raw = os.environ.get(name, default)
    return [x.strip() for x in raw.split(",") if x.strip()]


def _req_list(name: str) -> list[str]:
    items = _list(name)
    if not items:
        raise RuntimeError(f"Environment variable {name} is missing (comma-separated list)")
    return items


@dataclass(frozen=True)
class Config:
    public_url: str
    oidc_issuer: str
    oidc_client_id: str
    oidc_client_secret: str
    api_url: str
    api_key: str
    api_key_name: str
    pocketid_public_url: str
    secret: str
    allowed_groups: list[str]
    protected_groups: list[str]
    protected_users: list[str]
    data_dir: Path
    approval_minutes: int = 15
    session_hours: int = 8
    extra_redirect_uris: list[str] = field(default_factory=list)
    trusted_callback_domains: list[str] = field(default_factory=list)
    allow_any_redirect: bool = False

    @property
    def jwt_signing_key(self) -> str:
        return self._derive("jwt")

    @property
    def session_key(self) -> str:
        return self._derive("session")

    def _derive(self, purpose: str) -> str:
        return hmac.new(self.secret.encode(), purpose.encode(), hashlib.sha256).hexdigest()

    @classmethod
    def from_env(cls) -> "Config":
        secret = _req("PIDMCP_SECRET")
        if len(secret) < 32:
            raise RuntimeError("PIDMCP_SECRET must be at least 32 characters long")
        issuer = _req("PIDMCP_OIDC_ISSUER").rstrip("/")
        allowed = _req_list("PIDMCP_ALLOWED_GROUPS")
        return cls(
            public_url=_req("PIDMCP_PUBLIC_URL").rstrip("/"),
            oidc_issuer=issuer,
            oidc_client_id=_req("PIDMCP_OIDC_CLIENT_ID"),
            oidc_client_secret=_req("PIDMCP_OIDC_CLIENT_SECRET"),
            api_url=os.environ.get("POCKETID_API_URL", issuer).rstrip("/"),
            api_key=_req("POCKETID_API_KEY"),
            api_key_name=os.environ.get("POCKETID_API_KEY_NAME", "pocketid-mcp"),
            pocketid_public_url=os.environ.get("POCKETID_PUBLIC_URL", issuer).rstrip("/"),
            secret=secret,
            allowed_groups=allowed,
            # Default: the groups that may use the MCP server are also protected from it
            protected_groups=_list("PIDMCP_PROTECTED_GROUPS", ",".join(allowed)),
            protected_users=_list("PIDMCP_PROTECTED_USERS"),
            data_dir=Path(os.environ.get("PIDMCP_DATA_DIR", "/data")),
            approval_minutes=int(os.environ.get("PIDMCP_APPROVAL_MINUTES", "15")),
            session_hours=int(os.environ.get("PIDMCP_SESSION_HOURS", "8")),
            extra_redirect_uris=_list("PIDMCP_EXTRA_REDIRECT_URIS"),
            trusted_callback_domains=[d.lower() for d in _list("PIDMCP_TRUSTED_CALLBACK_DOMAINS")],
            allow_any_redirect=os.environ.get("PIDMCP_ALLOW_ANY_REDIRECT", "0").strip() in ("1", "true", "yes"),
        )
