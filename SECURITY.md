# Security Policy

## Reporting a vulnerability

Please report security issues privately to the repository owner
through GitHub (Security tab → "Report a vulnerability") rather
than opening a public issue. Include reproduction steps and the
affected app/commit. There is no bug-bounty program; this is a
small open-source project maintained in spare time, and fixes are
best-effort.

## Security model (read before deploying)

- The apps bind **127.0.0.1 by default** and are designed for
  local, single-machine use first.
- The vulnerability-management app supports real authentication
  (local users with hashed passwords, OIDC/Google sign-in, bearer
  API tokens) with per-user tenant isolation. It is **required**
  in standalone/hosted mode (`STANDALONE=1`) and turns on
  automatically when credentials are configured. `AUTH_DISABLED=1`
  is an explicit local-only no-auth mode — never expose an
  instance running that way.
- The CVE Intel and Attack Surface apps have no user auth; keep
  them on localhost or behind a reverse proxy with authentication.
- Scanner imports, finding titles, and other pasted text are
  treated as hostile input (validation, output escaping,
  parameterized SQL). See
  `apps/vulnerability-management/docs/SECURITY.md` for the
  detailed hardening notes and
  `apps/vulnerability-management/DEPLOYMENT.md` for the hosted
  deployment gates.
- Secrets come from environment variables only. Never commit
  `.env` files, API keys, databases, or real scanner exports —
  `.gitignore` covers the common cases, but check `git status`
  before every commit.

## Supported versions

Only the latest commit on `main` is supported.
