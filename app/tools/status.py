"""Abfrage von Freigaben."""

from __future__ import annotations

import json

from ..runtime import rt
from . import FREI, spec


@spec("System", read_only=True, stage=FREI, fixed=True)
async def freigabe_status(approval_id: str) -> dict:
    """Fragt den Stand einer Freigabe ab. Nach Freigabe auf der Web-Seite steht hier einmalig das Ergebnis
    des Werkzeugs (danach wird es gelöscht)."""
    from ..policy import current_caller

    r = rt()
    caller = current_caller()
    a = r.store.get_approval(approval_id)
    if a is None or a["requested_sub"] != caller.sub:
        raise ValueError("Freigabe nicht gefunden")
    out = {
        "id": a["id"],
        "werkzeug": a["tool"],
        "status": a["status"],
        "entschieden_von": a["decided_by"],
        "link": f"{r.cfg.public_url}/freigaben/{a['id']}",
    }
    if a["status"] == "erledigt":
        if a["fetched"]:
            out["ergebnis"] = "wurde bereits abgeholt"
        else:
            out["ergebnis"] = json.loads(a["result"]) if a["result"] else None
            r.store.mark_fetched(a["id"])
    elif a["status"] == "fehlgeschlagen":
        out["fehler"] = a["error"]
    return out
