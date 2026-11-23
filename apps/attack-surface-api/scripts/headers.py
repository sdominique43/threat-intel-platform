"""Grade a site's security headers.

One pass/warn/fail line per header, from the response headers of a fetch
the scanner already made — no new network call, no new dependency.
"""

import re

GRADED_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)

_MAX_AGE_RE = re.compile(r"max-age=(\d+)", re.IGNORECASE)

_REFERRER_VALUES = {
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "unsafe-url",
}

_VALUE_LEN = 120


def _quote(value: str) -> str:
    value = " ".join(value.split())
    return value if len(value) <= _VALUE_LEN else value[:_VALUE_LEN] + "…"


def _check(header: str, status: str, detail: str) -> dict:
    return {"header": header, "status": status, "detail": detail}


def _grade_hsts(headers: dict, url: str) -> dict:
    if not url.lower().startswith("https://"):
        return _check("Strict-Transport-Security", "fail",
                      "Not served over HTTPS — HSTS is only meaningful on HTTPS.")
    value = headers.get("strict-transport-security")
    if not value:
        return _check("Strict-Transport-Security", "fail",
                      "Missing — browsers will not enforce HTTPS.")
    match = _MAX_AGE_RE.search(value)
    if not match:
        return _check("Strict-Transport-Security", "warn",
                      f"No max-age directive — value: {_quote(value)}")
    max_age = int(match.group(1))
    if max_age < 31536000:
        return _check("Strict-Transport-Security", "warn",
                      f"max-age is {max_age}, under one year (31536000) — "
                      f"value: {_quote(value)}")
    if "includesubdomains" not in value.lower():
        return _check("Strict-Transport-Security", "warn",
                      f"No includeSubDomains — value: {_quote(value)}")
    return _check("Strict-Transport-Security", "pass",
                  f"max-age={max_age}; includeSubDomains")


def _grade_csp(headers: dict) -> dict:
    value = headers.get("content-security-policy")
    if not value:
        return _check("Content-Security-Policy", "fail",
                      "Missing — no content security policy.")
    lowered = value.lower()
    if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
        return _check("Content-Security-Policy", "warn",
                      "Allows 'unsafe-inline' or 'unsafe-eval' — "
                      f"value: {_quote(value)}")
    return _check("Content-Security-Policy", "pass",
                  f"Present — value: {_quote(value)}")


def _grade_xfo(headers: dict) -> dict:
    value = headers.get("x-frame-options")
    if not value:
        return _check("X-Frame-Options", "fail",
                      "Missing — the page can be framed by another site.")
    if value.strip().upper() in ("DENY", "SAMEORIGIN"):
        return _check("X-Frame-Options", "pass", f"Value: {value.strip()}")
    return _check("X-Frame-Options", "warn",
                  f"Unrecognized value: {_quote(value)}")


def _grade_xcto(headers: dict) -> dict:
    value = headers.get("x-content-type-options")
    if not value:
        return _check("X-Content-Type-Options", "fail",
                      "Missing — MIME sniffing is allowed.")
    if value.strip().lower() == "nosniff":
        return _check("X-Content-Type-Options", "pass", "Value: nosniff")
    return _check("X-Content-Type-Options", "warn",
                  f"Expected 'nosniff', got: {_quote(value)}")


def _grade_referrer(headers: dict) -> dict:
    value = headers.get("referrer-policy")
    if not value:
        return _check("Referrer-Policy", "fail",
                      "Missing — the browser default applies.")
    if value.strip().lower() in _REFERRER_VALUES:
        return _check("Referrer-Policy", "pass", f"Value: {value.strip()}")
    return _check("Referrer-Policy", "warn",
                  f"Unrecognized value: {_quote(value)}")


def _grade_permissions(headers: dict) -> dict:
    value = headers.get("permissions-policy")
    if not value:
        return _check("Permissions-Policy", "fail",
                      "Missing — browser features are not restricted.")
    return _check("Permissions-Policy", "pass",
                  f"Present — value: {_quote(value)}")


def grade_headers(headers: dict, url: str = "") -> list[dict]:
    """Grade the six security headers. Returns one check per header."""
    lowered = {k.lower(): v for k, v in (headers or {}).items()}
    return [
        _grade_hsts(lowered, url),
        _grade_csp(lowered),
        _grade_xfo(lowered),
        _grade_xcto(lowered),
        _grade_referrer(lowered),
        _grade_permissions(lowered),
    ]
