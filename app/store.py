"""SQLite storage for stages, approvals, audit log and settings."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS stages (
    tool TEXT PRIMARY KEY,
    stage TEXT NOT NULL,
    changed_by TEXT,
    changed_at REAL
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    tool TEXT NOT NULL,
    args TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    requested_sub TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    status TEXT NOT NULL,          -- pending, running, denied, expired, withdrawn, done, failed
    decided_by TEXT,
    decided_at REAL,
    result TEXT,                   -- cleared once fetched
    error TEXT,
    fetched INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    actor TEXT NOT NULL,
    tool TEXT NOT NULL,
    args TEXT NOT NULL,
    stage TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    sub TEXT NOT NULL,
    name TEXT NOT NULL,
    login_at REAL NOT NULL,
    auth_time REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

# Keys whose values must never end up in the audit log
SCHEMA_VERSION = 1
LEGACY_STAGES = {"frei": "allow", "rueckfrage": "confirm", "freigabe": "approval", "aus": "off"}
LEGACY_STATUS = {
    "ausstehend": "pending",
    "wird ausgeführt": "running",
    "abgelehnt": "denied",
    "verfallen": "expired",
    "zurückgezogen": "withdrawn",
    "erledigt": "done",
    "fehlgeschlagen": "failed",
}
LEGACY_OUTCOMES = {"ausgeführt": "executed", "abgelehnt": "denied", "fehlgeschlagen": "failed", "wartet": "waiting"}
LEGACY_TOOLS = {
    "freigabe_status": "approval_status",
    "freigabe_zurueckziehen": "withdraw_approval",
    "meine_freigaben": "list_my_approvals",
    "stufe_geaendert": "stage_changed",
}

SECRET_KEYS = {"secret", "token", "link", "client_secret", "createdsecret", "password"}


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: ("***" if k.lower() in SECRET_KEYS else redact(v)) for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)
        self._migrate()
        try:
            path.chmod(0o600)
        except OSError:
            pass

    def _migrate(self) -> None:
        """Schema version 1: German stage/status/tool names from 1.0 renamed to English."""
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version >= SCHEMA_VERSION:
            return
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                for table, column, mapping in (
                    ("stages", "stage", LEGACY_STAGES),
                    ("audit", "stage", LEGACY_STAGES),
                    ("approvals", "status", LEGACY_STATUS),
                    ("audit", "outcome", LEGACY_OUTCOMES),
                    ("audit", "tool", LEGACY_TOOLS),
                    ("approvals", "tool", LEGACY_TOOLS),
                    ("stages", "tool", LEGACY_TOOLS),
                ):
                    for old, new in mapping.items():
                        self._db.execute(f"UPDATE {table} SET {column}=? WHERE {column}=?", (new, old))
                self._db.execute(
                    "UPDATE approvals SET decided_by='withdrawn (client)' WHERE decided_by='zurückgezogen (Claude)'"
                )
                self._db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def _q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    # --- Settings -------------------------------------------------------
    def get_setting(self, key: str, default: str = "") -> str:
        rows = self._q("SELECT value FROM settings WHERE key=?", (key,))
        return rows[0]["value"] if rows else default

    def set_setting(self, key: str, value: str) -> None:
        self._q(
            "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    # --- Web sessions (server-side, so signing out takes effect at once)
    def create_session(self, sub: str, name: str, auth_time: float, max_hours: int) -> str:
        sid = secrets.token_urlsafe(24)
        now = time.time()
        self._q("DELETE FROM sessions WHERE login_at < ?", (now - max_hours * 3600,))
        self._q(
            "INSERT INTO sessions(sid,sub,name,login_at,auth_time) VALUES(?,?,?,?,?)",
            (sid, sub, name, now, auth_time),
        )
        return sid

    def get_session(self, sid: str, max_hours: int) -> dict | None:
        rows = self._q("SELECT * FROM sessions WHERE sid=? AND login_at > ?", (sid, time.time() - max_hours * 3600))
        return dict(rows[0]) if rows else None

    def delete_session(self, sid: str) -> None:
        self._q("DELETE FROM sessions WHERE sid=?", (sid,))

    # --- Stages ---------------------------------------------------------
    def stage_overrides(self) -> dict[str, str]:
        return {r["tool"]: r["stage"] for r in self._q("SELECT tool, stage FROM stages")}

    def set_stage(self, tool: str, stage: str | None, actor: str) -> None:
        if stage is None:
            self._q("DELETE FROM stages WHERE tool=?", (tool,))
        else:
            self._q(
                "INSERT INTO stages(tool,stage,changed_by,changed_at) VALUES(?,?,?,?) "
                "ON CONFLICT(tool) DO UPDATE SET stage=excluded.stage, changed_by=excluded.changed_by, "
                "changed_at=excluded.changed_at",
                (tool, stage, actor, time.time()),
            )

    # --- Approvals -----------------------------------------------------
    def create_approval(self, tool: str, args: dict, actor: str, sub: str, minutes: int) -> str:
        approval_id = secrets.token_urlsafe(12)
        now = time.time()
        self._q(
            "INSERT INTO approvals(id,tool,args,requested_by,requested_sub,created_at,expires_at,status) "
            "VALUES(?,?,?,?,?,?,?,'pending')",
            (approval_id, tool, json.dumps(args, ensure_ascii=False), actor, sub, now, now + minutes * 60),
        )
        return approval_id

    def expire_approvals(self) -> None:
        self._q(
            "UPDATE approvals SET status='expired' WHERE status='pending' AND expires_at < ?",
            (time.time(),),
        )
        # Delete results (may contain secrets) after one day at the latest
        self._q("UPDATE approvals SET result=NULL WHERE result IS NOT NULL AND created_at < ?", (time.time() - 86400,))

    def get_approval(self, approval_id: str) -> dict | None:
        self.expire_approvals()
        rows = self._q("SELECT * FROM approvals WHERE id=?", (approval_id,))
        return dict(rows[0]) if rows else None

    def claim_approval(self, approval_id: str, decided_by: str, approve: bool) -> bool:
        """Atomically moves a pending approval on. False if it is not (or no longer) pending."""
        self.expire_approvals()
        status = "running" if approve else "denied"
        with self._lock:
            cur = self._db.execute(
                "UPDATE approvals SET status=?, decided_by=?, decided_at=? WHERE id=? AND status='pending'",
                (status, decided_by, time.time(), approval_id),
            )
            return cur.rowcount == 1

    def withdraw_approval(self, approval_id: str, sub: str) -> bool:
        """Withdraw one's own pending approval (atomic)."""
        self.expire_approvals()
        with self._lock:
            cur = self._db.execute(
                "UPDATE approvals SET status='withdrawn', decided_by='withdrawn (client)', decided_at=? "
                "WHERE id=? AND requested_sub=? AND status='pending'",
                (time.time(), approval_id, sub),
            )
            return cur.rowcount == 1

    def list_own_approvals(self, sub: str, limit: int = 20) -> list[dict]:
        self.expire_approvals()
        return [
            dict(r)
            for r in self._q(
                "SELECT id,tool,args,created_at,expires_at,status FROM approvals WHERE requested_sub=? "
                "ORDER BY (status='pending') DESC, created_at DESC LIMIT ?",
                (sub, limit),
            )
        ]

    def finish_approval(self, approval_id: str, result: Any = None, error: str | None = None) -> None:
        self._q(
            "UPDATE approvals SET status=?, result=?, error=? WHERE id=?",
            (
                "failed" if error else "done",
                None if error else json.dumps(result, ensure_ascii=False),
                error,
                approval_id,
            ),
        )

    def mark_fetched(self, approval_id: str) -> None:
        self._q("UPDATE approvals SET fetched=1, result=NULL WHERE id=?", (approval_id,))

    def list_approvals(self, limit: int = 100) -> list[dict]:
        self.expire_approvals()
        return [
            dict(r)
            for r in self._q(
                "SELECT id,tool,args,requested_by,created_at,expires_at,status,decided_by,decided_at,error "
                "FROM approvals ORDER BY (status='pending') DESC, created_at DESC LIMIT ?",
                (limit,),
            )
        ]

    def pending_count(self) -> int:
        self.expire_approvals()
        return self._q("SELECT COUNT(*) AS n FROM approvals WHERE status='pending'")[0]["n"]

    # --- Audit ----------------------------------------------------------
    def audit(self, actor: str, tool: str, args: dict, stage: str, outcome: str, detail: str = "") -> None:
        self._q(
            "INSERT INTO audit(ts,actor,tool,args,stage,outcome,detail) VALUES(?,?,?,?,?,?,?)",
            (time.time(), actor, tool, json.dumps(redact(args), ensure_ascii=False), stage, outcome, detail[:500]),
        )

    def list_audit(self, limit: int = 500) -> list[dict]:
        return [dict(r) for r in self._q("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))]
