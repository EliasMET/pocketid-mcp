"""Kleine Web-Oberfläche: Freigaben, Stufen, Audit, Status. Login über Pocket ID."""

from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from authlib.integrations.starlette_client import OAuth, OAuthError
from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .policy import Forbidden, Policy, caller_from_claims
from .pocketid import PocketIDError
from .tools import STAGE_LABELS, STAGES

TEMPLATES = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    autoescape=select_autoescape(["html"]),
)

REAUTH_SECONDS = 300  # Freigeben nur mit frischer Passkey-Anmeldung

def build_csp(issuer: str) -> str:
    """form-action muss den Anbieter erlauben: Safari prüft auch Weiterleitungen nach einem Formular
    (Freigeben -> /login?reauth=1 -> Pocket ID)."""
    from urllib.parse import urlparse

    u = urlparse(issuer)
    origin = f"{u.scheme}://{u.netloc}"
    return (
        "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        f"form-action 'self' {origin}; frame-ancestors 'none'; base-uri 'none'"
    )


def _fmt_ts(ts: float | None) -> str:
    if not ts:
        return "–"
    return datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M:%S")


TEMPLATES.filters["ts"] = _fmt_ts
TEMPLATES.filters["pretty"] = lambda v: json.dumps(v, ensure_ascii=False, indent=2)


def register_web(mcp: Any, policy: Policy) -> None:
    r = policy.r
    cfg = r.cfg
    oauth = OAuth()
    oauth.register(
        name="pocketid",
        server_metadata_url=f"{cfg.oidc_issuer}/.well-known/openid-configuration",
        client_id=cfg.oidc_client_id,
        client_secret=cfg.oidc_client_secret,
        client_kwargs={"scope": "openid profile email groups", "code_challenge_method": "S256"},
    )
    health_cache: dict[str, Any] = {"ts": 0.0, "ok": None}
    csp = build_csp(cfg.oidc_issuer)

    # ------------------------------------------------------------------ helpers
    def render(request: Request, name: str, **ctx: Any) -> HTMLResponse:
        user = current_user(request)
        html = TEMPLATES.get_template(name).render(
            user=user,
            csrf=request.session.get("csrf", ""),
            pending=r.store.pending_count() if user else 0,
            paused=policy.paused(),
            **ctx,
        )
        return secure(HTMLResponse(html))

    def secure(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = csp
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store, no-transform"  # Cloudflare soll kein Skript (WebMCP, Insights) einschleusen
        return resp

    def current_user(request: Request) -> dict | None:
        sid = request.session.get("sid")
        if not sid:
            return None
        sess = r.store.get_session(sid, cfg.session_hours)
        if sess is None:
            request.session.clear()
            return None
        return sess

    def need_login(request: Request) -> Response | None:
        if current_user(request) is None:
            request.session["next"] = request.url.path
            return RedirectResponse("/login", status_code=303)
        return None

    async def check_post(request: Request) -> dict:
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != cfg.public_url:
            raise Forbidden("Falsche Herkunft")
        form = await request.form()
        token = str(form.get("csrf", ""))
        if not token or not secrets.compare_digest(token, request.session.get("csrf", "")):
            raise Forbidden("CSRF-Prüfung fehlgeschlagen")
        return dict(form)

    # ------------------------------------------------------------------ login
    @mcp.custom_route("/login", methods=["GET"])
    async def login(request: Request) -> Response:
        extra = {"prompt": "login"} if request.query_params.get("reauth") == "1" else {}
        return await oauth.pocketid.authorize_redirect(request, f"{cfg.public_url}/ui/callback", **extra)

    @mcp.custom_route("/ui/callback", methods=["GET"])
    async def ui_callback(request: Request) -> Response:
        try:
            token = await oauth.pocketid.authorize_access_token(request)
        except OAuthError as exc:
            return secure(HTMLResponse(f"Anmeldung fehlgeschlagen: {exc.error}", status_code=400))
        claims = dict(token.get("userinfo") or {})
        try:
            caller = caller_from_claims(claims, cfg.allowed_groups)
        except Forbidden as exc:
            return secure(HTMLResponse(str(exc), status_code=403))
        nxt = request.session.get("next") or "/"
        old_sid = request.session.get("sid")
        if old_sid:
            r.store.delete_session(old_sid)
        auth_time = float(claims.get("auth_time") or 0)
        request.session.clear()
        request.session["sid"] = r.store.create_session(caller.sub, caller.name, auth_time, cfg.session_hours)
        request.session["csrf"] = secrets.token_urlsafe(24)
        if not nxt.startswith("/") or nxt.startswith("//"):
            nxt = "/"
        return RedirectResponse(nxt, status_code=303)

    @mcp.custom_route("/logout", methods=["POST"])
    async def logout(request: Request) -> Response:
        try:
            await check_post(request)
        except Forbidden:
            return secure(RedirectResponse("/", status_code=303))
        if request.session.get("sid"):
            r.store.delete_session(request.session["sid"])
        request.session.clear()
        return secure(RedirectResponse("/", status_code=303))

    # ------------------------------------------------------------------ seiten
    @mcp.custom_route("/", methods=["GET"])
    async def index(request: Request) -> Response:
        if current_user(request) is None:
            return render(request, "login.html")
        return RedirectResponse("/freigaben", status_code=303)

    @mcp.custom_route("/freigaben", methods=["GET"])
    async def approvals(request: Request) -> Response:
        if (resp := need_login(request)) is not None:
            return resp
        items = r.store.list_approvals()
        for a in items:
            a["args_obj"] = json.loads(a["args"])
        return render(request, "freigaben.html", items=items, now=time.time())

    @mcp.custom_route("/freigaben/{approval_id}", methods=["GET"])
    async def approval_detail(request: Request) -> Response:
        if (resp := need_login(request)) is not None:
            return resp
        a = r.store.get_approval(request.path_params["approval_id"])
        if a is None:
            return render(request, "meldung.html", titel="Nicht gefunden", text="Diese Freigabe gibt es nicht.")
        args = json.loads(a["args"])
        target, target_error = await current_target(policy, a["tool"], args)
        return render(
            request,
            "freigabe.html",
            a=a,
            args=args,
            target=target,
            target_error=target_error,
            spec=policy.specs.get(a["tool"]),
            now=time.time(),
            fresh=time.time() - float((current_user(request) or {}).get("auth_time") or 0) <= REAUTH_SECONDS,
        )

    @mcp.custom_route("/freigaben/{approval_id}", methods=["POST"])
    async def approval_decide(request: Request) -> Response:
        if (resp := need_login(request)) is not None:
            return resp
        approval_id = request.path_params["approval_id"]
        try:
            form = await check_post(request)
        except Forbidden as exc:
            return render(request, "meldung.html", titel="Abgelehnt", text=str(exc))
        user = current_user(request) or {}
        if form.get("action") == "approve":
            if time.time() - float(user.get("auth_time") or 0) > REAUTH_SECONDS:
                request.session["next"] = f"/freigaben/{approval_id}"
                return RedirectResponse("/login?reauth=1", status_code=303)
            try:
                res = await policy.execute_approval(mcp, approval_id, user.get("name", "?"))
            except Forbidden as exc:
                return render(request, "meldung.html", titel="Nicht möglich", text=str(exc))
            if not res["ok"]:
                return render(request, "meldung.html", titel="Fehlgeschlagen", text=res["error"])
        else:
            policy.deny_approval(approval_id, user.get("name", "?"))
        return RedirectResponse(f"/freigaben/{approval_id}", status_code=303)

    @mcp.custom_route("/werkzeuge", methods=["GET"])
    async def tools_page(request: Request) -> Response:
        if (resp := need_login(request)) is not None:
            return resp
        overrides = r.store.stage_overrides()
        areas: dict[str, list[dict]] = {}
        for spec in policy.specs.values():
            areas.setdefault(spec.area, []).append(
                {
                    "spec": spec,
                    "stage": policy.stage(spec.name),
                    "changed": spec.name in overrides and not spec.fixed,
                    "doc": (spec.fn.__doc__ or "").strip().split("\n")[0],
                }
            )
        return render(request, "werkzeuge.html", areas=areas, stages=STAGES, labels=STAGE_LABELS)

    @mcp.custom_route("/werkzeuge", methods=["POST"])
    async def tools_save(request: Request) -> Response:
        if (resp := need_login(request)) is not None:
            return resp
        try:
            form = await check_post(request)
        except Forbidden as exc:
            return render(request, "meldung.html", titel="Abgelehnt", text=str(exc))
        user = (current_user(request) or {}).get("name", "?")
        for spec in policy.specs.values():
            if spec.fixed:
                continue
            new = form.get(f"stage_{spec.name}")
            if new not in STAGES:
                continue
            old = policy.stage(spec.name)
            if new == old:
                continue
            r.store.set_stage(spec.name, None if new == spec.default_stage else new, user)
            policy.audit(user, "stufe_geaendert", {"werkzeug": spec.name, "von": old, "nach": new}, "-", "ausgeführt")
        return RedirectResponse("/werkzeuge", status_code=303)

    @mcp.custom_route("/audit", methods=["GET"])
    async def audit_page(request: Request) -> Response:
        if (resp := need_login(request)) is not None:
            return resp
        return render(request, "audit.html", items=r.store.list_audit())

    @mcp.custom_route("/status", methods=["GET"])
    async def status_page(request: Request) -> Response:
        if (resp := need_login(request)) is not None:
            return resp
        api_ok, api_error, key = True, "", None
        try:
            keys = await r.api.list_all("/api-keys")
            key = next((k for k in keys if k.get("name") == cfg.api_key_name), None)
        except PocketIDError as exc:
            api_ok, api_error = exc.status not in (0, 401), str(exc)
        days_left = None
        if key and key.get("expiresAt"):
            try:
                exp = datetime.fromisoformat(key["expiresAt"].replace("Z", "+00:00"))
                days_left = (exp - datetime.now(timezone.utc)).days
            except ValueError:
                pass
        return render(
            request,
            "status.html",
            api_ok=api_ok,
            api_error=api_error,
            key=key,
            key_name=cfg.api_key_name,
            days_left=days_left,
            cfg=cfg,
        )

    @mcp.custom_route("/status", methods=["POST"])
    async def status_save(request: Request) -> Response:
        if (resp := need_login(request)) is not None:
            return resp
        try:
            form = await check_post(request)
        except Forbidden as exc:
            return render(request, "meldung.html", titel="Abgelehnt", text=str(exc))
        user = (current_user(request) or {}).get("name", "?")
        paused = "1" if form.get("paused") == "1" else "0"
        r.store.set_setting("paused", paused)
        policy.audit(user, "pause", {"pausiert": paused == "1"}, "-", "ausgeführt")
        return RedirectResponse("/status", status_code=303)

    # ------------------------------------------------------------------ health
    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(request: Request) -> Response:
        if time.time() - health_cache["ts"] > 60:
            try:
                await r.api.get("/admin/users", **{"pagination[limit]": 1})
                health_cache["ok"] = True
            except PocketIDError:
                health_cache["ok"] = False
            health_cache["ts"] = time.time()
        return JSONResponse({"ok": True, "pocketid_api": "ok" if health_cache["ok"] else "fehler"})


async def current_target(policy: Policy, tool: str, args: dict) -> tuple[Any, str]:
    """Aktueller Stand des Ziels für die Freigabe-Seite."""
    r = policy.r
    try:
        if "client_id" in args and tool != "create_client":
            c = await r.api.get(f"/admin/clients/{args['client_id']}")
            c.pop("credentials", None)
            return c, ""
        if "user_id" in args:
            uid = await r.resolve_user_id(args["user_id"])
            u = await r.api.get(f"/admin/users/{uid}")
            return {k: u.get(k) for k in ("id", "username", "displayName", "email", "isAdmin", "disabled")} | {
                "groups": [g["name"] for g in u.get("userGroups") or []]
            }, ""
        if "group_id" in args:
            gid = (await r.resolve_group_ids([args["group_id"]]))[0]
            g = await r.api.get(f"/admin/user-groups/{gid}")
            return {
                "id": g["id"],
                "name": g["name"],
                "members": [u["username"] for u in g.get("users") or []],
                "allowedOidcClients": [c["name"] for c in (g.get("allowedClients") or g.get("allowedOidcClients")) or []],
            }, ""
    except (PocketIDError, ValueError) as exc:
        return None, str(exc)
    return None, ""
