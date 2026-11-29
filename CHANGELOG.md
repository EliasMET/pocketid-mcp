# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.0.0] – first public release

### Changed
- Everything is in English now: tools, tool output, error messages, web UI and docs.
- Renamed tools: `freigabe_status` → `approval_status`, `meine_freigaben` → `list_my_approvals`,
  `freigabe_zurueckziehen` → `withdraw_approval`.
- Renamed stages: `frei`/`rueckfrage`/`freigabe`/`aus` → `allow`/`confirm`/`approval`/`off`.
- Renamed web routes: `/freigaben` → `/approvals`, `/werkzeuge` → `/tools`.
- `PIDMCP_ALLOWED_GROUPS` is now required. `PIDMCP_PROTECTED_GROUPS` defaults to the allowed groups.
- `PIDMCP_TRUSTED_CALLBACK_DOMAINS` has no default any more: if it is empty, every new client needs approval.
- `create_client` defaults `allowed_groups` to `PIDMCP_ALLOWED_GROUPS`.

### Added
- MIT license, security policy, contributing guide, example `compose.yaml` and documented `.env.example`.
- `scripts/setup_client.py`: creates the server's OIDC client in Pocket ID and writes it to `.env`.
- CI: tests on every push and pull request; tagged releases publish a multi-arch image to GHCR.
- The status page shows the trusted callback domains.

### Upgrading from 1.x
- The SQLite database is migrated automatically on first start (stage overrides, approvals and the audit log
  get the new English values).
- Set `PIDMCP_ALLOWED_GROUPS` (and `PIDMCP_TRUSTED_CALLBACK_DOMAINS` if you relied on the old default).
- Reconnect your MCP clients so they pick up the renamed tools.

## [1.0.0]
- Internal, German-language version.
