# Security policy

pocketid-mcp holds an admin API key for your identity provider, so security issues matter a lot here.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting instead:
*Security → Report a vulnerability* on this repository.

Please include what you found, how to reproduce it, and what an attacker could do with it. You will get an answer
within a week. Once a fix is released, you are credited in the changelog unless you prefer not to be.

## Supported versions

Only the latest release gets security fixes.

## Scope

In scope, for example:
- bypassing an approval, the fresh-passkey requirement, the protection list or the group check
- getting secrets or one-time links into the audit log or logs
- CSRF, XSS or session issues in the web UI
- path or parameter injection into Pocket ID API calls

Out of scope:
- issues in Pocket ID itself (report those to the [Pocket ID project](https://github.com/pocket-id/pocket-id))
- attacks that need an already compromised Pocket ID admin account or a compromised host
- an MCP client doing something you allowed at the *allow* or *confirm* stage
