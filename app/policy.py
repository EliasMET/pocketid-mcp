"""Zugang, Stufen, Schutzliste, Freigaben und Audit – als FastMCP-Middleware vor jedem Werkzeug."""

from __future__ import annotations

import inspect
import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Sequence, get_type_hints
from urllib.parse import urlparse

from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.tools.base import ToolResult
from mcp.types import TextContent, ToolAnnotations
from pydantic import ConfigDict, ValidationError, create_model

from .pocketid import PocketIDError, q
from .runtime import Runtime, rt
from .store import redact
from .tools import AUS, FREI, FREIGABE, RUECKFRAGE, STAGES, ToolSpec

log = logging.getLogger("pocketid_mcp.audit")


class Forbidden(Exception):
    pass


# IDs und Namen, die in API-Pfade gehen: keine Schrägstriche, ?, #, %, Leerzeichen, kein "." / ".."
ID_RE = re.compile(r"^(?!\.+$)[A-Za-z0-9_.@-]{1,128}$")
ID_KEYS = {"client_id", "user_id", "group_id", "secret_id", "passkey_id", "approval_id", "target_id"}
ID_LIST_KEYS = {"client_ids", "users", "groups", "allowed_groups"}


def build_args_model(fn: Any) -> Any:
    """Strenges Pydantic-Modell aus der Signatur: keine Typumwandlung ("true" ist kein bool), keine Extra-Felder."""
    hints = get_type_hints(fn, include_extras=True)
    fields: dict[str, Any] = {}
    for pname, param in inspect.signature(fn).parameters.items():
        default = ... if param.default is inspect.Parameter.empty else param.default
        fields[pname] = (hints[pname], default)
    return create_model(f"{fn.__name__}_args", __config__=ConfigDict(strict=True, extra="forbid"), **fields)


def _host_trusted(url: str, domains: list[str]) -> bool:
    try:
        u = urlparse(url)
    except ValueError:
        return False
    host = (u.hostname or "").lower()
    if u.scheme != "https" or u.username or u.password:
        return False
    return any(host == d or host.endswith("." + d) for d in domains)


@dataclass(frozen=True)
class Caller:
    sub: str
    name: str
    groups: tuple[str, ...]


def caller_from_claims(claims: dict, allowed_groups: list[str]) -> Caller:
    groups = claims.get("groups") or []
    if not isinstance(groups, list):
        raise Forbidden("Kein Zugang: groups-Claim fehlt oder hat falsches Format")
    caller = Caller(
        sub=str(claims.get("sub") or ""),
        name=str(claims.get("preferred_username") or claims.get("email") or claims.get("sub") or "?"),
        groups=tuple(groups),
    )
    if not caller.sub or not set(caller.groups) & set(allowed_groups):
        raise Forbidden("Kein Zugang: Konto ist in keiner erlaubten Gruppe")
    return caller


def current_caller() -> Caller:
    token = get_access_token()
    if token is None:
        raise Forbidden("Nicht angemeldet")
    return caller_from_claims(token.claims or {}, rt().cfg.allowed_groups)


# --------------------------------------------------------------------------
# Stufen
# --------------------------------------------------------------------------
class Policy:
    def __init__(self, runtime: Runtime, specs: dict[str, ToolSpec]):
        self.r = runtime
        self.specs = specs
        self.models = {name: build_args_model(spec.fn) for name, spec in specs.items()}

    def validate(self, name: str, args: dict) -> dict:
        """Argumente streng prüfen und mit Standardwerten zurückgeben – alle weiteren Prüfungen nutzen nur das."""
        try:
            data = self.models[name].model_validate(args).model_dump()
        except ValidationError as exc:
            first = exc.errors()[0]
            loc = ".".join(str(x) for x in first.get("loc", ()))
            raise Forbidden(f"Ungültige Argumente ({loc}: {first.get('msg')})") from None
        for key in ID_KEYS:
            val = data.get(key)
            if val is not None and not ID_RE.match(val):
                raise Forbidden(f"Ungültige ID in {key}")
        for key in ID_LIST_KEYS:
            for val in data.get(key) or []:
                if not ID_RE.match(val):
                    raise Forbidden(f"Ungültiger Eintrag in {key}")
        return data

    async def _is_protected_user(self, user: str, caller_sub: str) -> bool:
        try:
            uid = await self.r.resolve_user_id(user)
        except ValueError:
            return False
        return uid in await self.r.protected_user_ids(caller_sub)

    async def _is_protected_group(self, group: str) -> bool:
        try:
            gid = (await self.r.resolve_group_ids([group]))[0]
        except ValueError:
            return False
        return gid in await self.r.protected_group_ids()

    def stage(self, name: str) -> str:
        spec = self.specs.get(name)
        if spec is None:
            return AUS
        if spec.fixed:
            return spec.default_stage
        override = self.r.store.stage_overrides().get(name)
        return override if override in STAGES else spec.default_stage

    def paused(self) -> bool:
        return self.r.store.get_setting("paused", "0") == "1"

    # ----------------------------------------------------------------------
    # Immer Freigabe, egal welche Stufe eingestellt ist
    # ----------------------------------------------------------------------
    async def escalation(self, name: str, args: dict, caller_sub: str) -> str | None:
        trusted = self.r.cfg.trusted_callback_domains
        if name == "update_user":
            if args.get("is_admin") is True:
                return "Admin-Rechte vergeben"
            if args.get("disabled") is True:
                return "Benutzer sperren"
            if any(args.get(k) is not None for k in ("username", "email", "email_verified")):
                if await self._is_protected_user(args["user_id"], caller_sub):
                    return "Name/E-Mail eines geschützten Kontos ändern"
        if name == "create_user":
            if args.get("is_admin"):
                return "Admin-Rechte vergeben"
            if args.get("groups"):
                try:
                    ids = set(await self.r.resolve_group_ids(list(args["groups"])))
                except ValueError:
                    ids = set()
                if ids & await self.r.protected_group_ids():
                    return "Benutzer in geschützte Gruppe aufnehmen"
        if name == "create_client":
            if args.get("is_public"):
                return "öffentlicher Client"
            if args.get("skip_consent"):
                return "Client ohne Zustimmungsseite"
            if not args.get("pkce"):
                return "Client ohne PKCE"
            urls = list(args.get("callback_urls") or []) + list(args.get("logout_callback_urls") or [])
            if args.get("backchannel_logout_url"):
                urls.append(args["backchannel_logout_url"])
            if args.get("launch_url"):
                urls.append(args["launch_url"])
            bad = [u for u in urls if not _host_trusted(u, trusted)]
            if bad:
                return f"Adresse außerhalb von {', '.join(trusted)}: {bad[0]}"
        if name == "update_client":
            for key in ("callback_urls", "logout_callback_urls", "backchannel_logout_url", "is_public", "launch_url"):
                if args.get(key) is not None:
                    return f"Sicherheitsrelevantes Feld ändern ({key})"
            if args.get("skip_consent") is True:
                return "Zustimmungsseite abschalten"
            if args.get("pkce") is False:
                return "PKCE abschalten"
            if args.get("requires_reauthentication") is False:
                return "erneute Anmeldung abschalten"
        if name == "set_custom_claims":
            target = args["target_id"]
            if args["target"] == "group" and await self._is_protected_group(target):
                return "Claims einer geschützten Gruppe ändern"
            if args["target"] == "user" and await self._is_protected_user(target, caller_sub):
                return "Claims eines geschützten Kontos ändern"
        return None

    # ----------------------------------------------------------------------
    # Schutzliste: nie erlaubt
    # ----------------------------------------------------------------------
    async def check_protection(self, name: str, args: dict, caller_sub: str) -> None:
        spec = self.specs.get(name)
        if spec is None or spec.read_only:
            return
        cfg = self.r.cfg

        own = cfg.oidc_client_id
        cid = args.get("client_id")
        if name == "create_client":
            if cid and cid.lower() == own.lower():
                raise Forbidden("Diese Client-ID ist reserviert (eigener Client geschützt)")
        elif cid:
            if cid.lower() == own.lower():
                raise Forbidden("Der eigene Client des MCP ist geschützt")
            # Vergleich mit der ID, die Pocket ID tatsächlich auflöst
            try:
                found = await self.r.api.get(f"/oidc/clients/{q(cid)}")
            except PocketIDError:
                found = None
            if isinstance(found, dict) and str(found.get("id", "")).lower() == own.lower():
                raise Forbidden("Der eigene Client des MCP ist geschützt")
        if name == "set_group_allowed_clients":
            try:
                gid = (await self.r.resolve_group_ids([args["group_id"]]))[0]
                current = await self.r.api.get(f"/user-groups/{q(gid)}")
                had_own = any(c.get("id") == own for c in current.get("allowedOidcClients") or [])
            except (ValueError, PocketIDError):
                had_own = None
            wants_own = any(c.lower() == own.lower() for c in args.get("client_ids") or [])
            if had_own is None or had_own != wants_own:
                raise Forbidden("Zugang zum eigenen Client des MCP (geschützt) lässt sich hier nicht ändern")

        # Gruppen
        if "group_id" in args:
            try:
                gid = (await self.r.resolve_group_ids([args["group_id"]]))[0]
            except ValueError:
                gid = None
            if gid and gid in await self.r.protected_group_ids():
                if name in ("delete_group", "update_group"):
                    raise Forbidden("Geschützte Gruppe kann nicht gelöscht oder umbenannt werden")
                if name == "set_group_members":
                    wanted = set()
                    for u in args.get("users") or []:
                        try:
                            wanted.add(await self.r.resolve_user_id(u))
                        except ValueError:
                            pass
                    missing = await self.r.protected_user_ids(caller_sub) - wanted
                    if missing:
                        raise Forbidden("Geschützte Konten müssen Mitglied der geschützten Gruppe bleiben")

        # Benutzer
        if "user_id" in args and name != "create_user":
            try:
                uid = await self.r.resolve_user_id(args["user_id"])
            except ValueError:
                uid = None
            if uid and uid in await self.r.protected_user_ids(caller_sub):
                if name in ("delete_user", "delete_user_passkey", "create_one_time_login"):
                    raise Forbidden("Geschütztes Konto: Löschen, Passkeys entfernen und Einmal-Links sind gesperrt")
                if name == "update_user" and (args.get("disabled") is True or args.get("is_admin") is False):
                    raise Forbidden("Geschütztes Konto kann nicht gesperrt oder herabgestuft werden")
                if name == "set_user_groups":
                    try:
                        wanted = set(await self.r.resolve_group_ids(list(args.get("groups") or [])))
                    except ValueError:
                        wanted = set()
                    if not (await self.r.protected_group_ids()) <= wanted:
                        raise Forbidden("Geschütztes Konto muss in den geschützten Gruppen bleiben")

        # Gruppen-Beschränkung eines Clients: geschützte Gruppe darf beim eigenen Client nicht fehlen
        # (eigener Client ist oben schon komplett gesperrt)

    # ----------------------------------------------------------------------
    # Freigaben ausführen (aus der Web-Oberfläche)
    # ----------------------------------------------------------------------
    async def execute_approval(self, mcp: Any, approval_id: str, approver: str) -> dict:
        a = self.r.store.get_approval(approval_id)
        if a is None:
            raise Forbidden("Freigabe nicht gefunden")
        if not self.r.store.claim_approval(approval_id, approver, approve=True):
            raise Forbidden("Freigabe steht nicht mehr aus")
        args = json.loads(a["args"])
        name = a["tool"]
        try:
            if self.paused():
                raise Forbidden("MCP ist pausiert")
            if self.stage(name) == AUS:
                raise Forbidden("Werkzeug ist inzwischen ausgeschaltet")
            args = self.validate(name, args)
            await self.check_protection(name, args, a["requested_sub"])
            tool = await mcp.get_tool(name)
            if tool is None:
                raise Forbidden("Werkzeug gibt es nicht mehr")
            res: ToolResult = await tool.run(args)
            result = result_payload(res)
        except Exception as exc:  # noqa: BLE001
            err = error_text(exc)
            self.r.store.finish_approval(approval_id, error=err)
            self.audit(a["requested_by"], name, args, FREIGABE, "fehlgeschlagen", f"freigegeben von {approver}: {err}")
            return {"ok": False, "error": err}
        self.r.store.finish_approval(approval_id, result=result)
        self.audit(a["requested_by"], name, args, FREIGABE, "ausgeführt", f"freigegeben von {approver}")
        return {"ok": True}

    def deny_approval(self, approval_id: str, approver: str) -> bool:
        a = self.r.store.get_approval(approval_id)
        if a is None or not self.r.store.claim_approval(approval_id, approver, approve=False):
            return False
        self.audit(a["requested_by"], a["tool"], json.loads(a["args"]), FREIGABE, "abgelehnt", f"von {approver}")
        return True

    def audit(self, actor: str, tool: str, args: dict, stage: str, outcome: str, detail: str = "") -> None:
        self.r.store.audit(actor, tool, args, stage, outcome, detail)
        log.info(
            json.dumps(
                {"actor": actor, "tool": tool, "args": redact(args), "stage": stage, "outcome": outcome, "detail": detail},
                ensure_ascii=False,
            )
        )


def result_payload(res: ToolResult) -> Any:
    if res.structured_content is not None:
        sc = res.structured_content
        if isinstance(sc, dict) and set(sc) == {"result"}:
            return sc["result"]
        return sc
    return "\n".join(getattr(b, "text", "") for b in res.content)


def error_text(exc: Exception) -> str:
    if isinstance(exc, PocketIDError):
        return str(exc)
    if isinstance(exc, (Forbidden, ValueError, ToolError)):
        return str(exc)
    cause = exc.__cause__
    if isinstance(cause, (PocketIDError, Forbidden, ValueError)):
        return str(cause)
    return f"{type(exc).__name__}: {exc}"


# --------------------------------------------------------------------------
# Middleware
# --------------------------------------------------------------------------
class GuardMiddleware(Middleware):
    def __init__(self, policy: Policy):
        self.p = policy

    async def on_list_tools(self, context: MiddlewareContext, call_next) -> Sequence[Any]:
        tools = await call_next(context)
        out = []
        for tool in tools:
            spec = self.p.specs.get(tool.name)
            if spec is None:
                continue
            stage = self.p.stage(tool.name)
            if stage == AUS:
                continue
            ann = ToolAnnotations(
                title=tool.annotations.title if tool.annotations else None,
                read_only_hint=spec.read_only,
                destructive_hint=(not spec.read_only) and stage in (RUECKFRAGE, FREIGABE),
                idempotent_hint=spec.read_only,
                open_world_hint=False,
            )
            desc = tool.description or ""
            if stage == FREIGABE:
                desc += "\n\nBraucht eine Freigabe: gibt einen Link zurück, den der Nutzer öffnen und freigeben muss; das Ergebnis danach mit freigabe_status holen."
            out.append(tool.model_copy(update={"annotations": ann, "description": desc}))
        return out

    async def on_call_tool(self, context: MiddlewareContext, call_next) -> ToolResult:
        name = context.message.name
        args = dict(context.message.arguments or {})
        r = self.p.r
        try:
            caller = current_caller()
        except Forbidden as exc:
            raise ToolError(str(exc)) from None

        spec = self.p.specs.get(name)
        stage = self.p.stage(name)
        if spec is None or stage == AUS:
            self.p.audit(caller.name, name, args, stage, "abgelehnt", "ausgeschaltet")
            raise ToolError(f"Werkzeug {name} ist ausgeschaltet")
        try:
            args = self.p.validate(name, args)
        except Forbidden as exc:
            self.p.audit(caller.name, name, dict(context.message.arguments or {}), stage, "abgelehnt", str(exc))
            raise ToolError(str(exc)) from None
        if self.p.paused() and not spec.read_only:
            self.p.audit(caller.name, name, args, stage, "abgelehnt", "pausiert")
            raise ToolError("Der MCP ist pausiert: ändernde Werkzeuge sind gesperrt (Web-Oberfläche → Status)")

        try:
            await self.p.check_protection(name, args, caller.sub)
            reason = None if spec.read_only else await self.p.escalation(name, args, caller.sub)
        except Forbidden as exc:
            self.p.audit(caller.name, name, args, stage, "abgelehnt", str(exc))
            raise ToolError(str(exc)) from None
        except PocketIDError as exc:
            raise ToolError(str(exc)) from None

        if stage == FREIGABE or reason:
            approval_id = r.store.create_approval(name, args, caller.name, caller.sub, r.cfg.approval_minutes)
            link = f"{r.cfg.public_url}/freigaben/{approval_id}"
            self.p.audit(caller.name, name, args, FREIGABE, "wartet", reason or "")
            text = (
                f"Freigabe nötig{f' ({reason})' if reason else ''}. Bitte dem Nutzer diesen Link nennen: {link}\n"
                f"Gültig {r.cfg.approval_minutes} Minuten. Danach freigabe_status mit id={approval_id} aufrufen."
            )
            return ToolResult(
                content=[TextContent(type="text", text=text)],
                structured_content={"freigabe": "ausstehend", "id": approval_id, "link": link, "grund": reason},
            )

        try:
            result = await call_next(context)
        except Exception as exc:
            self.p.audit(caller.name, name, args, stage, "fehlgeschlagen", error_text(exc))
            msg = error_text(exc)
            raise ToolError(msg) from None
        self.p.audit(caller.name, name, args, stage, "ausgeführt")
        return result
