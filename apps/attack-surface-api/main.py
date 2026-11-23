"""Attack Surface API — thin FastAPI wiring only.

All logic lives in scripts/: models, crt.sh client, DNS client, network
scanner, security-headers grader, and the report orchestrator. This file
only wires HTTP to them.
"""

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from scripts.models import ScanReport, ScanRequest
from scripts.report import AttackSurfaceScanner

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(title="Attack Surface API", version="1.0.0")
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
