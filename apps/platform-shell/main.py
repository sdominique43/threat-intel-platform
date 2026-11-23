"""Platform Shell — one address for the whole platform.

Thin entry point: all logic lives in scripts/ (routes, proxy).
Run: uvicorn main:app --port 8000

The shell is a front door, not a fourth app: it serves no data of its
own. It proxies page and API requests to the three apps behind it
(attack-surface 8001, cve-intel 8002, vuln-mgmt 8003) so everything
lives under one address: http://127.0.0.1:8000/

Pages:
  /                  -> /hunter/brief (the daily threat brief)
  /hunter/           -> Threat Hunter CVE lookup (8002 /)
  /hunter/brief      -> Threat Hunter dashboard (8002 /brief)
  /brief, /triage/*  -> 8002 (the Hunter pages link to these directly)
  /vuln/             -> Vulnerability Management queue (8003 /)
  /scan/             -> Attack Surface scan (8001 /)
APIs: /api/* is routed to the owning app by path prefix (see
scripts/routes.py). The three apps are still reachable directly on
their own ports; the shell is just the address to use.
"""

import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse

from scripts.env import load_env
from scripts.proxy import forward
from scripts.routes import BACKENDS, page_target, route_api

# Backend addresses come from `.env` (see .env.example) or the real
# environment, which always wins over the file.
load_env()

app = FastAPI(title="Platform Shell")

HUNTER_URL = os.environ.get("HUNTER_URL", "http://127.0.0.1:8002").rstrip("/")
VULN_URL = os.environ.get("VULN_URL", "http://127.0.0.1:8003").rstrip("/")
SCAN_URL = os.environ.get("SCAN_URL", "http://127.0.0.1:8001").rstrip("/")
BASES = {"hunter": HUNTER_URL, "vuln": VULN_URL, "scan": SCAN_URL}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def _with_headers(response):
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    return response


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    return _with_headers(await call_next(request))


@app.get("/")
async def index():
    return RedirectResponse("/hunter/brief", status_code=307)


@app.get("/hunter")
@app.get("/hunter/")
async def hunter_home(request: Request):
    return await forward(BASES["hunter"], "/", request)


@app.get("/hunter/brief")
async def hunter_brief(request: Request):
    return await forward(BASES["hunter"], "/brief", request)


@app.get("/brief")
async def brief(request: Request):
    return await forward(BASES["hunter"], "/brief", request)


@app.get("/hunter/triage/{cve_id}")
@app.get("/triage/{cve_id}")
async def triage(request: Request, cve_id: str):
    return await forward(BASES["hunter"], f"/triage/{cve_id}", request)


@app.get("/vuln")
@app.get("/vuln/")
async def vuln_home(request: Request):
    return await forward(BASES["vuln"], "/", request)


@app.get("/scan")
@app.get("/scan/")
async def scan_home(request: Request):
    return await forward(BASES["scan"], "/", request)


@app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def api(request: Request, path: str):
    # route_api's prefixes include the "api/" segment, and FastAPI
    # hands us the path without it — put it back before matching.
    target = route_api(f"api/{path}")
    if target is None:
        return JSONResponse({"detail": f"No app owns /api/{path}."}, status_code=404)
    base = BASES[target]
    return await forward(base, f"/api/{path}", request)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
