"""Store migration and configuration from the environment."""

from __future__ import annotations

import sqlite3

import pytest

from app.config import Config
from app.store import SCHEMA, Store


def test_migrates_legacy_german_values(tmp_path):
    path = tmp_path / "pocketid-mcp.sqlite3"
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    db.execute("INSERT INTO stages(tool,stage) VALUES('delete_user','aus'),('list_users','rueckfrage')")
    db.execute(
        "INSERT INTO approvals(id,tool,args,requested_by,requested_sub,created_at,expires_at,status,decided_by) "
        "VALUES('a1','delete_user','{}','alice','u1',0,9999999999,'erledigt',NULL),"
        "('a2','delete_user','{}','alice','u1',0,9999999999,'zurückgezogen','zurückgezogen (Claude)')"
    )
    db.execute(
        "INSERT INTO audit(ts,actor,tool,args,stage,outcome) VALUES"
        "(0,'alice','freigabe_status','{}','frei','ausgeführt'),(0,'alice','delete_user','{}','freigabe','wartet')"
    )
    db.commit()
    db.close()

    store = Store(path)
    assert store.stage_overrides() == {"delete_user": "off", "list_users": "confirm"}
    assert store.get_approval("a1")["status"] == "done"
    a2 = store.get_approval("a2")
    assert (a2["status"], a2["decided_by"]) == ("withdrawn", "withdrawn (client)")
    audit = {(e["tool"], e["stage"], e["outcome"]) for e in store.list_audit()}
    assert audit == {("approval_status", "allow", "executed"), ("delete_user", "approval", "waiting")}

    # idempotent: a second start changes nothing
    Store(path)
    assert sqlite3.connect(path).execute("PRAGMA user_version").fetchone()[0] == 1


def _env(monkeypatch, **extra):
    base = {
        "PIDMCP_PUBLIC_URL": "https://mcp.example.com/",
        "PIDMCP_OIDC_ISSUER": "https://auth.example.com",
        "PIDMCP_OIDC_CLIENT_ID": "cid",
        "PIDMCP_OIDC_CLIENT_SECRET": "secret",
        "POCKETID_API_KEY": "key",
        "PIDMCP_SECRET": "x" * 32,
        "PIDMCP_ALLOWED_GROUPS": "admins, ops",
    }
    for k in list(base) + ["PIDMCP_PROTECTED_GROUPS", "PIDMCP_TRUSTED_CALLBACK_DOMAINS"]:
        monkeypatch.delenv(k, raising=False)
    for k, v in (base | extra).items():
        if v is not None:
            monkeypatch.setenv(k, v)


def test_config_defaults(monkeypatch):
    _env(monkeypatch)
    cfg = Config.from_env()
    assert cfg.public_url == "https://mcp.example.com"
    assert cfg.allowed_groups == ["admins", "ops"]
    assert cfg.protected_groups == ["admins", "ops"]  # defaults to the allowed groups
    assert cfg.trusted_callback_domains == []  # nothing trusted unless configured
    assert cfg.api_url == "https://auth.example.com"


def test_config_requires_allowed_groups(monkeypatch):
    _env(monkeypatch, PIDMCP_ALLOWED_GROUPS=None)
    with pytest.raises(RuntimeError, match="PIDMCP_ALLOWED_GROUPS"):
        Config.from_env()


def test_config_short_secret(monkeypatch):
    _env(monkeypatch, PIDMCP_SECRET="short")
    with pytest.raises(RuntimeError, match="32"):
        Config.from_env()
