"""Dünner Client für die Pocket-ID-Admin-API (X-API-Key). Seit Pocket ID v3 liegt die Verwaltung unter /api/admin."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

USER_AGENT = "pocketid-mcp/1.0"


def q(segment: str) -> str:
    """Ein Pfadsegment sicher einsetzen (kein /, ?, #, .. möglich)."""
    seg = quote(str(segment), safe="")
    if seg in ("", ".", ".."):
        raise ValueError("ungültige ID")
    return seg


class PocketIDError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"Pocket ID antwortet {status}: {message}")
        self.status = status
        self.message = message


class PocketID:
    def __init__(self, base_url: str, api_key: str, transport: httpx.AsyncBaseTransport | None = None):
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/") + "/api",
            headers={"X-API-Key": api_key, "User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=httpx.Timeout(15.0),
            follow_redirects=False,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            resp = await self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise PocketIDError(0, f"nicht erreichbar ({type(exc).__name__})") from exc
        if resp.status_code >= 400:
            try:
                body = resp.json()
                # v3: RFC-7807-Problem (title/detail), v2: error/message
                msg = body.get("detail") or body.get("error") or body.get("message") or body.get("title") or str(body)
            except ValueError:
                msg = resp.text[:300]
            raise PocketIDError(resp.status_code, str(msg))
        if resp.status_code == 204 or not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            return resp.text

    async def get(self, path: str, **params: Any) -> Any:
        return await self.request("GET", path, params=params or None)

    async def post(self, path: str, json: Any = None, **kw: Any) -> Any:
        return await self.request("POST", path, json=json, **kw)

    async def put(self, path: str, json: Any = None) -> Any:
        return await self.request("PUT", path, json=json)

    async def patch(self, path: str, json: Any = None) -> Any:
        """JSON Merge Patch (Pocket ID v3): nur die gesendeten Felder ändern sich."""
        return await self.request("PATCH", path, json=json)

    async def delete(self, path: str) -> Any:
        return await self.request("DELETE", path)

    async def list_all(self, path: str, search: str | None = None, limit: int = 100) -> list[dict]:
        """Holt alle Seiten einer paginierten Liste (höchstens 10 Seiten)."""
        items: list[dict] = []
        page = 1
        while page <= 10:
            params: dict[str, Any] = {"pagination[page]": page, "pagination[limit]": limit}
            if search:
                params["search"] = search
            data = await self.get(path, **params)
            if isinstance(data, list):
                return data
            items.extend(data.get("data", []))
            pag = data.get("pagination", {})
            if page >= int(pag.get("totalPages", 1) or 1):
                break
            page += 1
        return items
