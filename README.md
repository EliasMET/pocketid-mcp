# pocketid-mcp

Kleiner Remote-MCP-Server, mit dem Claude (claude.ai, Desktop, Handy, Claude Code) Pocket ID verwaltet:
OIDC-Clients, Benutzer, Gruppen und eigene Claims. Anmeldung per OAuth über Pocket ID selbst, gefährliche
Aktionen brauchen eine Freigabe auf einer kleinen Web-Seite.

- MCP: `https://pocketid-mcp.trophyhub.me/mcp` (Streamable HTTP)
- Oberfläche: `https://pocketid-mcp.trophyhub.me/` (Freigaben, Stufen, Audit-Log, Status/Notaus)

## Aufbau

| Teil | Paket |
|---|---|
| MCP-Server, OAuth für Claude (DCR + CIMD) | [FastMCP](https://gofastmcp.com) 4.2 mit `OIDCProxy` |
| Login dahinter | Pocket-ID-Client „Pocket-ID-MCP“ (vertraulich, PKCE, nur `akadmins`) |
| Pocket-ID-Admin-API | httpx mit `X-API-Key` aus der `.env` |
| Oberfläche | Starlette-Routen + Jinja2, Login per Authlib, kein JavaScript |
| Speicher | SQLite (`/data/pocketid-mcp.sqlite3`), OAuth-Tokens verschlüsselt in `/data/fastmcp` |

Claude registriert sich beim MCP (Pocket ID kann kein DCR), der MCP leitet die Anmeldung an Pocket ID weiter
und prüft im ID-Token die Gruppe. Standard: nur Redirects zu `claude.ai`/`claude.com` und Loopback; mit
`PIDMCP_ALLOW_ANY_REDIRECT=1` darf sich jeder MCP-Client registrieren (ChatGPT, Cursor, …), Schutz dann nur über
Zustimmungsseite, Passkey und Gruppe.

## Stufen

| Stufe | Wirkung |
|---|---|
| frei | läuft sofort |
| Rückfrage | läuft sofort; das Werkzeug ist als „ändernd/zerstörend“ markiert, Claude-Apps fragen vorher nach |
| Freigabe | der Server speichert den Aufruf und liefert einen Link; erst nach Klick auf „Freigeben“ wird ausgeführt, Claude holt das Ergebnis mit `freigabe_status` |
| aus | Werkzeug unsichtbar und gesperrt |

Standard: Lesen frei; Anlegen/Ändern Rückfrage; Löschen, Secrets, Gruppen-/Rechteänderungen, Einmal-Links,
Passkeys entfernen Freigabe. Pro Werkzeug in der Oberfläche änderbar.

**Immer Freigabe** (unabhängig von der Stufe): Admin-Rechte vergeben, Benutzer sperren, Benutzer in geschützte
Gruppe aufnehmen, **jede** Änderung an geschützten Konten (`update_user`), Claims geschützter Konten/Gruppen; Clients anlegen, die öffentlich sind,
die Zustimmungsseite überspringen, kein PKCE nutzen oder Adressen außerhalb von `PIDMCP_TRUSTED_CALLBACK_DOMAINS`
haben; bei bestehenden Clients Callback-/Logout-/Launch-URLs, „öffentlich“, Zustimmung, PKCE oder erneute
Anmeldung lockern.

**Freigeben** verlangt eine frische Passkey-Anmeldung (höchstens 5 Minuten alt, `prompt=login`) – so kann
eine Claude-Sitzung mit Browserzugriff nicht selbst freigeben. Web-Sitzungen liegen serverseitig, Abmelden wirkt
sofort.

**Eingaben** werden vor allen Prüfungen streng validiert (keine Typumwandlung, keine Extra-Felder); IDs dürfen nur
`A-Z a-z 0-9 _ . @ -` enthalten und werden zusätzlich URL-kodiert in API-Pfade eingesetzt.

**Nie erlaubt** (Schutzliste): eigener Client des MCP, geschützte Gruppen (`akadmins`) löschen/umbenennen/leeren,
eigenes und geschützte Konten löschen, sperren, herabstufen, Passkeys entfernen, Einmal-Links erzeugen.

**Notaus:** Status → „Pausieren“ sperrt alle ändernden Werkzeuge sofort.

Client-Secrets und Einmal-Links gehen an Claude zurück (bewusst so entschieden), stehen aber nie im Audit-Log;
Ergebnisse von Freigaben werden nach dem Abholen bzw. nach spätestens einem Tag gelöscht.

## Werkzeuge

Clients: `list_clients`, `get_client`, `create_client`, `update_client`, `set_client_logo`, `delete_client`,
`create_client_secret`, `delete_client_secret`, `set_client_allowed_groups`
Benutzer: `list_users`, `get_user`, `list_user_passkeys`, `create_user`, `update_user`, `delete_user`,
`set_user_groups`, `create_one_time_login`, `delete_user_passkey`
Gruppen/Claims: `list_groups`, `get_group`, `get_custom_claims`, `create_group`, `update_group`,
`set_custom_claims`, `delete_group`, `set_group_members`, `set_group_allowed_clients`
System: `freigabe_status`, `meine_freigaben`, `freigabe_zurueckziehen` (nur eigene, ausstehende; laufen immer, auch bei Pause)

## Entwicklung

```bash
uv venv --python 3.13 .venv
uv pip install --python .venv/bin/python --require-hashes -r requirements.txt
uv pip install --python .venv/bin/python -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Abhängigkeiten ändern: `requirements.in` anpassen, dann
`uv pip compile --python-version 3.13 --generate-hashes requirements.in -o requirements.txt`.

## Betrieb (mt-server)

- Ordner `/DATA/AppData/pocketid-mcp`: `compose.yaml` und `deploy.sh` aus `deploy/`, `.env` nach
  `deploy/env.example` (600), `data/` (1000:1000, 700).
- Ausrollen vom MacBook: `deploy/ship.sh` – Tests, `git archive HEAD` per SSH auf den mt-server,
  dort `docker build` als `pocketid-mcp:candidate`, dann `deploy.sh`: SQLite sichern, tauschen, bei
  ungesundem Container zurück auf `:previous`. Kein Auto-Deploy (GitHub Actions nur von Hand).
- Claude verbinden: Connector mit `https://pocketid-mcp.trophyhub.me/mcp` anlegen bzw.
  `claude mcp add --transport http pocketid https://pocketid-mcp.trophyhub.me/mcp`.
- Verbindung trennen: Pocket ID → „Meine Apps“ → Pocket-ID-MCP widerrufen, oder `PIDMCP_SECRET` ändern.
