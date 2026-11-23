"""Proxy: forward one request to a backend app and return its answer.

The backends all run on this machine (127.0.0.1), so the connection is
direct — no egress proxy. Method, query string, headers, and body are
forwarded; status, body, and the safe response headers come back. A
backend that cannot be reached (not started yet) answers 502 with a
readable message instead of hanging or returning an empty page.
"""

from __future__ import annotations

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse, Response

from .http_client import make_async_client

# Hop-by-hop headers never cross the proxy, in either direction.
_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-connection", "te", "trailer",
    "proxy-authorization", "proxy-authenticate", "upgrade",
    "transfer-encoding", "content-length",
}
# The client already decodes the body, so the encoding header must not
# survive either, or the browser would try to decode it twice.
_RESPONSE_SKIP = _HOP_BY_HOP | {"content-encoding"}


async def forward(base_url: str, path: str, request: Request) -> Response:
    url = base_url + path
    if request.url.query:
        url += "?" + request.url.query
    headers = {
        name: value
        for name, value in request.headers.items()
        if name.lower() not in _HOP_BY_HOP and name.lower() != "host"
    }
    # Mark the request as coming through the shell. The backends use
    # this to tell a shell-forwarded page load apart from a browser
    # opening them directly on their own port — the direct visit gets
    # redirected to the shell's address instead.
    headers["x-platform-shell"] = "1"
    body = await request.body() if request.method in ("POST", "PUT", "PATCH", "DELETE") else None
    try:
        async with make_async_client(timeout=180.0) as client:
            upstream = await client.request(
                request.method, url, headers=headers, content=body
            )
    except httpx.ConnectError:
        return JSONResponse(
            {"detail": f"{base_url} is not reachable — is that app running? (./start.sh starts all four.)"},
            status_code=502,
        )
    except httpx.TimeoutException:
        return JSONResponse(
            {"detail": f"{base_url} took too long to answer {path}."},
            status_code=504,
        )
    except httpx.HTTPError as e:
        return JSONResponse(
            {"detail": f"Could not reach {base_url}: {e}."},
            status_code=502,
        )
    passthrough = {
        name: value
        for name, value in upstream.headers.items()
        if name.lower() not in _RESPONSE_SKIP
    }
    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        headers=passthrough,
        media_type=upstream.headers.get("content-type"),
    )
