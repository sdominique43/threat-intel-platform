# Threat Intel Platform

Three apps that run as one pipeline: find what's exposed, watch
what's dangerous about it, and work it to done — all under one
address, **http://127.0.0.1:8000/**, served by the platform shell.

```
Attack Surface API  ──scan──>  asset inventory
CVE Intel API       ──watch──>  new CVEs matched to your assets
Vulnerability Mgmt  ──track──>  the findings queue, scored + SLA'd
```

- **Attack Surface API** (`apps/attack-surface-api`) —
  subdomains, DNS, open ports, HTTP/TLS for a domain you own.
  Feeds the asset inventory through discovery.
- **CVE Intel API** (`apps/cve-intel-api`) — the Threat
  Hunter: NVD + CISA KEV + FIRST EPSS + GitHub Advisory DB + OSV,
  a daily brief, pre-CVE precursor watch, rising-EPSS watch, KEV
  due dates, public-PoC flags, ransomware flags, an OWASP/SANS
  risk score, team triage packs, a team chat brief, and a fix
  watch. Its dashboard is at `/hunter/brief` through the shell.
- **Vulnerability Management** (`apps/vulnerability-management`)
  — the hub: the findings queue, asset inventory,
  scoring, SLA rules, scanner imports, enrichment, and ownership
  checks. The other two apps feed it; it asks the Threat Hunter
  for scores.

## Quickstart

```bash
git clone https://github.com/sdominique43/threat-intel-platform.git
cd threat-intel-platform
```

GitHub no longer accepts your account password for cloning — use a
personal access token as the password (Settings → Developer
settings → Personal access tokens, classic, `repo` scope), or
`gh auth login`. And run commands one at a time: pasting a whole
block with `#` comment lines feeds them to the username prompt.

Python **3.12 or newer is required** — the pinned FastAPI and
uvicorn both need Python >= 3.10. If `python3 --version` shows
3.9, install 3.12 first (`brew install python@3.12`, or the
installer at python.org/downloads).

```bash
bash setup.sh   # creates the venvs + installs deps (local only)
./start.sh      # starts the shell plus all three apps
```

`setup.sh` rebuilds any venv that was made with an old Python, so
it is safe to re-run. The first run takes a few minutes.

Optional: copy each app's `.env.example` to `.env` and fill it in
(SMTP for the brief, chat webhook, GitHub token — see each file).

Open **http://127.0.0.1:8000/** — one address for all three tools.
It opens on the daily threat brief; the sidebar tabs switch between
Threat Hunter, CVE Lookup, Vuln Queue, and Attack Surface. The first
load takes ~30 seconds while the caches warm up; after that it is
instant. Ctrl-C stops all four services, or run `bash stop.sh`
(which also works when the start terminal is already closed).

Each app also runs on its own for development: `cd apps/<name>`
then `uvicorn main:app`. In normal use, open only
http://127.0.0.1:8000/ — a browser opening an app on its own port
is sent to the shell. See each app's README for its own endpoints
and config.

## Layout

```
apps/attack-surface-api/     scans: subdomains, DNS, ports, HTTP/TLS
apps/cve-intel-api/          intel: brief, watchlist, precursors, triage packs
  docs/DEMO.md               the 5-minute run-through (show it to a senior)
  json/                      watchlist.json, packages.json
  tests/                     test scripts
apps/vulnerability-management/  the hub: findings, assets, scoring, SLA
  samples/                   scanner import samples
apps/platform-shell/         the front door: one address (port 8000),
                             proxies pages + APIs to the three apps
start.sh                     start the shell plus all three apps
```

## Honesty rules

Free public sources only, no keys required. A source that cannot
be reached says so instead of failing silently, and a missing score
shows as n/a. Real network results need a real network — the
sandbox distorts some lookups, so first real scans run on your
own machine.

## Security posture

Local-first: the apps bind 127.0.0.1 and the pipeline assumes a
trusted machine. The vulnerability-management app has real auth
(local users, OIDC/Google, bearer API tokens) with per-user tenant
isolation — required in standalone/hosted mode (`STANDALONE=1`),
automatic once credentials are configured, and explicitly off
only with `AUTH_DISABLED=1` for local use. The other apps have no
user auth; keep them on localhost or behind an authenticating
reverse proxy. Read `SECURITY.md` and
`apps/vulnerability-management/DEPLOYMENT.md` before hosting
anything. Demo and sample data is fictional.

## License

MIT — see `LICENSE`. Provided as-is, without warranty. Only scan
targets you own or have written authorization to test.
