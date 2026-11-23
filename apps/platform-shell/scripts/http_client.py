"""Shared httpx client factory (async for the proxy, sync for parity).

Same rules as the other apps' http_client.py: httpx reads proxy
settings from the environment by default, but its NO_PROXY parsing
crashes on bracketed IPv6 entries such as the ones this sandbox sets.
Build the client with trust_env=False and pass the proxy explicitly.
The backends are all on localhost, so the proxy is None (direct) by
default here — the egress proxy cannot reach this machine's own ports.
"""

import os
import ssl

import httpx


def _proxy_from_env() -> str | None:
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        value = os.environ.get(key)
        if value:
            return value
    return None


def _verify() -> str | bool:
    cafile = ssl.get_default_verify_paths().openssl_cafile
    if cafile and os.path.isfile(cafile):
        return cafile
    return True


def make_async_client(timeout: float, proxy: str | None = None) -> httpx.AsyncClient:
    """Async client for the proxy. proxy=None (default) connects direct;
    pass "env" to read HTTPS_PROXY/HTTP_PROXY from the environment."""
    if proxy == "env":
        proxy = _proxy_from_env()
    return httpx.AsyncClient(
        trust_env=False,
        proxy=proxy,
        timeout=timeout,
        follow_redirects=True,
        verify=_verify(),
    )


def make_client(timeout: float, proxy: str | None = None) -> httpx.Client:
    """Sync client, same rules (kept for scripts and tests)."""
    if proxy == "env":
        proxy = _proxy_from_env()
    return httpx.Client(
        trust_env=False,
        proxy=proxy,
        timeout=timeout,
        follow_redirects=True,
        verify=_verify(),
    )
