# Platform Shell

One address for the whole platform: **http://127.0.0.1:8000/**

The shell is a front door, not a fourth app — it serves no data of
its own. It proxies page and API requests to the three apps behind it
so everything lives under one address, with one sidebar everywhere.

## Tabs

| Tab | Path | App behind it |
| --- | --- | --- |
| Threat Hunter dashboard | `/hunter/brief` (also `/`) | CVE Intel API (8002) |
| CVE Lookup | `/hunter/` | CVE Intel API (8002) |
| Triage pack | `/triage/{cve_id}` | CVE Intel API (8002) |
| Vuln Queue | `/vuln/` | Vulnerability Management (8003) |
| Attack Surface | `/scan/` | Attack Surface API (8001) |

## How it routes

- **Pages** are proxied by path (see `main.py`): `/hunter/*` →
  8002, `/vuln/*` → 8003, `/scan/*` → 8001. `/brief` and
  `/triage/*` also proxy to 8002, because the Hunter's own pages
  link to those paths directly.
- **APIs** (`/api/*`) are routed by path prefix, longest match wins
  (see `scripts/routes.py`): `api/cve`, `api/brief`, `api/kev`,
  `api/watchlist`, `api/precursors`, `api/packages`, `api/epss`,
  `api/assets/matches`, `api/fix-watch`, `api/health` → 8002;
  `api/findings`, `api/assets`, `api/dashboard`, `api/report`,
  `api/discovery`, `api/ownership`, `api/enrichment` → 8003;
  `api/scan` → 8001. An unowned `/api/*` path answers 404.
- A backend that is not running answers **502** with a readable
  message naming it, instead of an empty page.

The three apps are unchanged apart from their sidebar links, which
now point at the shell's paths. Each app is still reachable directly
on its own port (8001 / 8002 / 8003); the shell is just the address
to use.

## Run

```bash
./start.sh            # starts the shell (8000) plus all three apps
```

Or on its own (the three apps must already be running):

```bash
cd apps/platform-shell
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn main:app --port 8000
```

## Configuration

Copy `.env.example` to `.env` to point the shell at apps running
elsewhere (`HUNTER_URL`, `VULN_URL`, `SCAN_URL`). Defaults are the
local `./start.sh` ports. Real environment variables always win over
`.env`, and `.env` is gitignored — never commit it.
