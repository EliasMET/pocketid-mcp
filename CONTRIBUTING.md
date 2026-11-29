# Contributing

Thanks for helping! Bug reports, ideas and pull requests are all welcome.

## Before you start

For anything bigger than a small fix, please open an issue first so we can agree on the approach. This matters
most for changes to `app/policy.py`: the approval and protection rules are the core of this project, and every
loosening needs a good reason.

## Development setup

```bash
uv venv --python 3.13 .venv
uv pip install --python .venv/bin/python --require-hashes -r requirements.txt
uv pip install --python .venv/bin/python -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

The tests use an in-memory fake of the Pocket ID API (`tests/conftest.py`). If you add a tool or touch a new API
route, extend the fake too.

## Pull requests

- Keep each PR focused on one change.
- Add tests: new tools need at least a happy path, and anything security-relevant needs a test showing the
  bad case is blocked.
- New tools default to a conservative stage: *approval* for anything destructive or permission-related.
- Never log or audit secrets. Values under keys like `secret`, `token` or `link` are redacted (`SECRET_KEYS` in
  `app/store.py`).
- Update `CHANGELOG.md` under *Unreleased*.

## Releases

Maintainers tag `vX.Y.Z`. CI then runs the tests and publishes `ghcr.io/eliasmet/pocketid-mcp` with the tags
`X.Y.Z`, `X.Y`, `X` and `latest`.
