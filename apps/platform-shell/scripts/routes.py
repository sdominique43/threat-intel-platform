"""Route table: which app owns which path.

API routing is by path prefix, longest match wins (the list is sorted
by length at import, so /api/assets/matches beats /api/assets):
  hunter (CVE Intel API, 8002): cve, search, kev, watchlist,
    precursors, packages, epss, assets/matches, blind-spots,
    sla-warnings, brief, fix-watch, health
  vuln (Vulnerability Management, 8003): findings, assets, dashboard,
    report, discovery, ownership, enrichment, engagements, scans,
    questionnaire
  scan (Attack Surface API, 8001): scan

Page routes live in main.py; page_target() is the same idea for the
few root-level pages the Hunter's own links point at (/brief,
/triage/*), so those links keep working when the page is served
through the shell.
"""

from __future__ import annotations

API_PREFIXES: dict[str, list[str]] = {
    "hunter": [
        "api/cve",
        "api/search",
        "api/kev",
        "api/watchlist",
        "api/precursors",
        "api/packages",
        "api/epss",
        "api/assets/matches",
        "api/blind-spots",
        "api/sla-warnings",
        "api/brief",
        "api/fix-watch",
        "api/health",
    ],
    "vuln": [
        "api/findings",
        "api/assets",
        "api/dashboard",
        "api/report",
        "api/discovery",
        "api/ownership",
        "api/enrichment",
        "api/engagements",
        "api/scans",
        "api/questionnaire",
    ],
    "scan": [
        "api/scan",
    ],
}

# Longest prefix first, so a more specific route always wins.
_SORTED: list[tuple[str, str]] = sorted(
    ((prefix, app) for app, prefixes in API_PREFIXES.items() for prefix in prefixes),
    key=lambda item: len(item[0]),
    reverse=True,
)

BACKENDS = ("hunter", "vuln", "scan")


def route_api(path: str) -> str | None:
    """Return the app owning an /api/* path (without the leading /),
    or None when no app owns it."""
    for prefix, app in _SORTED:
        if path == prefix or path.startswith(prefix + "/"):
            return app
    return None


def page_target(path: str) -> str | None:
    """Return the app owning a root-level page path, or None."""
    if path in ("/brief",) or path.startswith("/triage/"):
        return "hunter"
    return None
