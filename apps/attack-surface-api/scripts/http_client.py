"""Shared httpx client factory.

httpx reads proxy settings from the environment by default, but its
NO_PROXY parsing crashes on bracketed IPv6 entries (e.g. "[::1]") such
as the ones this sandbox sets — Client construction itself raises
httpx.InvalidURL, which is NOT an httpx.HTTPError, so it escaped the
per-source error handling and 500'd the whole scan. Building the client
with trust_env=False and passing the proxy explicitly (read from the
environment ourselves) gets the same behaviour without the crash: proxy
when one is configured, direct otherwise.

TLS verification uses the OS trust store when one exists (it carries
the egress proxy's CA in sandboxed/corporate environments, where
httpx's bundled certifi store fails verification), and falls back to
httpx's default otherwise.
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


def make_client(timeout: float) -> httpx.Client:
    return httpx.Client(
        trust_env=False,
        proxy=_proxy_from_env(),
        timeout=timeout,
        follow_redirects=True,
        verify=_verify(),
    )
