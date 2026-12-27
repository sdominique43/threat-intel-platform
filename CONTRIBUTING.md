# Contributing

Thanks for looking. This is a small, honesty-first security tool:
flags say what the data actually supports (KEV = known exploited,
"likely RCE" = evidence, not certainty), gaps are labeled instead
of papered over, and demo/sample data is fictional.

## Ground rules

- **No real client, employer, or personal data** in code, samples,
  tests, or issues. Use fictional hosts (`*.example`), TEST-NET
  IPs (203.0.113.0/24, 198.51.100.0/24), and invented owners.
- **No secrets** in commits. Configuration is env-only; update
  `.env.example` (empty values) when adding a setting.
- Keep the thin-entry-point style: logic in `scripts/` modules,
  routes thin, UI clean.
- New behavior needs tests. Each app's tests are plain Python
  scripts under `tests/` — run them all before opening a PR:

  ```bash
  cd apps/vulnerability-management
  python3 -m venv /tmp/vuln-mgmt-venv
  /tmp/vuln-mgmt-venv/bin/pip install -r requirements.txt
  for t in tests/test_*.py; do /tmp/vuln-mgmt-venv/bin/python "$t"; done
  ```

- Python 3.12+. Dependencies are pinned; discuss before adding one.
- Scanner-format changes: note in the PR whether they were tested
  against a real tenant export or only documented-format fixtures.

## Pull requests

Small, focused PRs with a plain-language summary of what changed,
how it was verified, and anything left unverified.
