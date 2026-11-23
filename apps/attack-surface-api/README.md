# Attack Surface API

A small FastAPI service that sketches a domain's external attack surface:
subdomains (via Certificate Transparency), DNS records, open ports on a
small common-ports list, HTTP/TLS details, and a security-headers grade
for any web service it finds. Built as a portfolio project — no API keys,
no paid services, nothing leaves your machine except the queries themselves.

## Only scan what you are allowed to scan

**Only run this against domains you own or have explicit permission to
test.** Port scanning and probing systems you do not own, without
authorization, can be illegal and can get your IP blocked. This tool is
for your own assets, labs, and authorized assessments.

## Run it

```bash
python3 -m venv /tmp/attack-surface-venv
/tmp/attack-surface-venv/bin/pip install -r requirements.txt
/tmp/attack-surface-venv/bin/uvicorn main:app --reload --port 8001
```

Open the shell at http://127.0.0.1:8000/scan/, enter a domain, and
hit Scan. Or call the API directly (through the shell):

```bash
curl -X POST http://127.0.0.1:8000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"domain": "example.com"}'
```

## Endpoints

| Method | Path | What it does |
| ------ | ---- | ------------ |
| GET | `/` | Web page (domain input + results) |
| GET | `/api/health` | `{"status": "ok"}` |
| POST | `/api/scan` | `{"domain": "example.com"}` → full JSON report |

## What a scan does

- **Subdomains** — queries crt.sh certificate transparency
  (`https://crt.sh/?q=%.<domain>&output=json`, free, no key). Results are
  deduped, wildcard entries are stripped to the base name, and the list
  is capped at 100.
- **DNS** — A, AAAA, CNAME, MX, TXT, NS via dnspython (5s timeout).
- **Ports** — TCP connect scan of 21, 22, 23, 25, 53, 80, 110, 143, 443,
  445, 3306, 5432, 6379, 8080, 8443, 27017, concurrent, 2s timeout,
  against the resolved A/AAAA IPs only. Only open ports are reported.
- **HTTP/TLS** — only for ports actually found open: fetches the root
  page (5s timeout, follows redirects) and records status, `Server`
  header, and page title; for 443 it reads the TLS certificate's expiry
  date and issuer via the `ssl` module.
- **Security headers** — every fetched page is graded on six headers:
  Strict-Transport-Security, Content-Security-Policy, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, and Permissions-Policy. Each
  gets pass, warn, or fail — missing is a fail, present-but-weak (a short
  HSTS max-age, a CSP allowing `unsafe-inline`) is a warn with the value
  quoted. The grade reuses the fetch the HTTP check already made, so
  there is no extra request.

## Honest limits

- **A source that fails does not fail the scan.** Each section carries
  its own error and the report keeps whatever did work. Nothing is ever
  invented to fill a gap — no fake subdomains, ports, or cert dates.
- crt.sh is a free public service and can be slow or rate-limited; a
  failed lookup shows up as "unavailable", not as zero subdomains.
- The port list is intentionally small (16 common ports). It finds
  obvious exposure; it is not a full scan and not a substitute for nmap.
- DNS answers depend on the machine's resolver. In sandboxed or
  restricted environments, DNS and outbound connections may fail — the
  report says so instead of pretending otherwise. Where raw DNS (UDP/53)
  is blocked, A/AAAA fall back to the system resolver and the report
  says so.
- In sandboxed environments with a transparent proxy, a TCP connect can
  succeed on every port even when the target does not listen on them —
  the sandbox answers the connection, not the target. If a scan reports
  all 16 ports open on a well-known site like example.com, that is the
  environment, not the target. Run it on your own machine for true
  results.
- Input validation: the domain is normalized (scheme, `www.`, path, and
  port stripped) and must be a plain domain name. IP addresses and empty
  input are rejected with HTTP 400.

## Layout

```
main.py                  # thin FastAPI wiring only
scripts/
  models.py              # pydantic request/response shapes
  crtsh_client.py        # crt.sh subdomain enumeration
  dns_client.py          # dnspython lookups
  scanner.py             # TCP port scan, HTTP fetch, TLS cert read
  headers.py             # security-headers grader (pass/warn/fail)
  report.py              # domain validation + scan orchestration
static/index.html        # web page
requirements.txt
README.md
```
