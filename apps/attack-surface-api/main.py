"""Attack Surface API — thin FastAPI wiring only.

All logic lives in scripts/: models, crt.sh client, DNS client, network
scanner, security-headers grader, and the report orchestrator. This file
only wires HTTP to them.
"""

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from scripts.models import ScanReport, ScanRequest
from scripts.report import AttackSurfaceScanner

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(title="Attack Surface API", version="1.0.0")

# One address for the whole platform: the shell on port 8000. A browser
# that opens this app directly on its own port gets sent to the shell's
# Attack Surface tab instead. Only page loads redirect — API calls (and
# the shell's own forwards, marked x-platform-shell) pass through, so
# the other apps can still call this API directly.
SHELL_URL = os.environ.get("SHELL_URL", "http://127.0.0.1:8000").rstrip("/")


@app.middleware("http")
async def redirect_direct_visits(request: Request, call_next):
    if (request.url.path == "/" and request.method == "GET"
            and "text/html" in request.headers.get("accept", "")
            and "x-platform-shell" not in request.headers):
        url = SHELL_URL + "/scan/"
        if request.url.query:
            url += "?" + request.url.query
        return RedirectResponse(url, status_code=307)
    return await call_next(request)

app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

scanner = AttackSurfaceScanner()


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/scan", response_model=ScanReport)
def scan(req: ScanRequest):
    try:
        return scanner.scan(req.domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/")
def index():
    return FileResponse(BASE_DIR / "static" / "index.html")
