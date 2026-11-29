"""Tools for checking and managing your own approval requests."""

from __future__ import annotations

import json
import time

from ..runtime import rt
from . import ALLOW, spec

A = "System"


@spec(A, read_only=True, stage=ALLOW, fixed=True)
async def approval_status(approval_id: str) -> dict:
    """Shows the state of an approval request. Once it has been approved in the web UI, the tool result is
    returned here exactly once (and deleted afterwards)."""
    from ..policy import current_caller

    r = rt()
    caller = current_caller()
    a = r.store.get_approval(approval_id)
    if a is None or a["requested_sub"] != caller.sub:
        raise ValueError("Approval not found")
    out = {
        "id": a["id"],
        "tool": a["tool"],
        "status": a["status"],
        "decided_by": a["decided_by"],
        "link": f"{r.cfg.public_url}/approvals/{a['id']}",
    }
    if a["status"] == "done":
        if a["fetched"]:
            out["result"] = "already fetched"
        else:
            out["result"] = json.loads(a["result"]) if a["result"] else None
            r.store.mark_fetched(a["id"])
    elif a["status"] == "failed":
        out["error"] = a["error"]
    return out


@spec(A, read_only=True, stage=ALLOW, fixed=True)
async def withdraw_approval(approval_id: str) -> dict:
    """Withdraws one of your own pending approval requests (e.g. wrong arguments or no longer needed).
    It can no longer be approved afterwards. Changes nothing in Pocket ID."""
    from ..policy import current_caller

    r = rt()
    caller = current_caller()
    a = r.store.get_approval(approval_id)
    if a is None or a["requested_sub"] != caller.sub:
        raise ValueError("Approval not found")
    if not r.store.withdraw_approval(approval_id, caller.sub):
        raise ValueError(f"Approval is no longer pending (status: {a['status']})")
    return {"id": approval_id, "tool": a["tool"], "status": "withdrawn"}


@spec(A, read_only=True, stage=ALLOW, fixed=True)
async def list_my_approvals(pending_only: bool = True) -> dict:
    """Lists your own approval requests (default: pending only) with ID, tool, arguments and expiry."""
    from ..policy import current_caller
    from ..store import redact

    r = rt()
    caller = current_caller()
    items = [
        {
            "id": a["id"],
            "tool": a["tool"],
            "arguments": redact(json.loads(a["args"])),
            "status": a["status"],
            "expires_in_minutes": max(0, round((a["expires_at"] - time.time()) / 60)) if a["status"] == "pending" else None,
            "link": f"{r.cfg.public_url}/approvals/{a['id']}",
        }
        for a in r.store.list_own_approvals(caller.sub)
        if not pending_only or a["status"] == "pending"
    ]
    return {"approvals": items, "count": len(items)}
