"""Abfrage von Freigaben."""

from __future__ import annotations

import json
import time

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


@spec("System", read_only=True, stage=FREI, fixed=True)
async def freigabe_zurueckziehen(approval_id: str) -> dict:
    """Zieht eine eigene, noch ausstehende Freigabe-Anfrage zurück (z. B. falsche Argumente oder nicht mehr
    nötig). Sie kann danach nicht mehr freigegeben werden. Ändert nichts in Pocket ID."""
    from ..policy import current_caller

    r = rt()
    caller = current_caller()
    a = r.store.get_approval(approval_id)
    if a is None or a["requested_sub"] != caller.sub:
        raise ValueError("Freigabe nicht gefunden")
    if not r.store.withdraw_approval(approval_id, caller.sub):
        raise ValueError(f"Freigabe steht nicht mehr aus (Status: {a['status']})")
    return {"id": approval_id, "werkzeug": a["tool"], "status": "zurückgezogen"}


@spec("System", read_only=True, stage=FREI, fixed=True)
async def meine_freigaben(nur_ausstehende: bool = True) -> dict:
    """Listet die eigenen Freigabe-Anfragen (Standard: nur ausstehende) mit ID, Werkzeug, Argumenten und Ablauf."""
    from ..policy import current_caller
    from ..store import redact

    r = rt()
    caller = current_caller()
    items = [
        {
            "id": a["id"],
            "werkzeug": a["tool"],
            "argumente": redact(json.loads(a["args"])),
            "status": a["status"],
            "verfaellt_in_minuten": max(0, round((a["expires_at"] - time.time()) / 60)) if a["status"] == "ausstehend" else None,
            "link": f"{r.cfg.public_url}/freigaben/{a['id']}",
        }
        for a in r.store.list_own_approvals(caller.sub)
        if not nur_ausstehende or a["status"] == "ausstehend"
    ]
    return {"freigaben": items, "count": len(items)}
