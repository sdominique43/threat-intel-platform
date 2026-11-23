"""Network probing: TCP port scan, HTTP fetch, TLS certificate read.

Everything here uses the standard library plus httpx — no nmap, no
external scanner. The port scan is a plain TCP connect scan against a
small list of commonly exposed ports, run concurrently with a short
timeout. Only open ports are reported; closed ports are not noise worth
returning. HTTP/TLS checks run only for ports that are actually open.
"""

import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

import httpx

from scripts.http_client import make_client

# Port -> best-known service name. Used for display only.
COMMON_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    5432: "postgres",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    27017: "mongodb",
}

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class PortScanner:
    """TCP connect scan of COMMON_PORTS against resolved IPs only."""

    def __init__(self, timeout: float = 2.0, workers: int = 16):
        self._timeout = timeout
        self._workers = workers

    def _probe(self, ip: str, port: int) -> dict | None:
        try:
            with socket.create_connection((ip, port), timeout=self._timeout):
                return {"port": port, "service": COMMON_PORTS[port], "ip": ip}
        except OSError:
            return None

    def scan(self, ips: list[str],
             ports: dict[int, str] | None = None) -> list[dict]:
        """Return the open ports found, sorted by port then IP."""
        ports = ports or COMMON_PORTS
        jobs = [(ip, port) for ip in ips for port in ports]
        found: list[dict] = []
        with ThreadPoolExecutor(max_workers=self._workers) as pool:
            for result in pool.map(lambda job: self._probe(*job), jobs):
                if result is not None:
                    found.append(result)
        return sorted(found, key=lambda r: (r["port"], r["ip"]))


class HttpTlsChecker:
    """Fetches a root page and reads a TLS certificate, when reachable."""

    def __init__(self, timeout: float = 5.0):
        self._timeout = timeout

    def fetch_http(self, url: str) -> dict:
        """GET the root page; return status, Server header, page title."""
        result: dict = {"url": url, "status": None, "server": None,
                        "title": None, "final_url": None, "headers": {},
                        "error": None}
        try:
            with make_client(self._timeout) as client:
                resp = client.get(
                    url,
                    headers={"User-Agent": "attack-surface-api/1.0"},
                )
        except httpx.HTTPError as exc:
            result["error"] = f"HTTP request failed: {exc}"
            return result
        except ValueError:
            # Includes httpx.InvalidURL (not an HTTPError): the fetch is
            # unavailable, not a reason to fail the whole scan.
            result["error"] = "HTTP request failed: unusable URL or proxy setup"
            return result
        result["status"] = resp.status_code
        result["server"] = resp.headers.get("server")
        result["final_url"] = str(resp.url)
        result["headers"] = dict(resp.headers)
        match = _TITLE_RE.search(resp.text)
        if match:
            title = re.sub(r"\s+", " ", match.group(1)).strip()
            result["title"] = title[:200] if title else None
        return result

    def get_tls(self, host: str, port: int = 443) -> dict:
        """Read the TLS certificate: expiry date and issuer."""
        result: dict = {"host": host, "not_after": None,
                        "issuer": None, "error": None}
        context = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=self._timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert()
        except (OSError, ssl.SSLError) as exc:
            result["error"] = f"TLS handshake failed: {exc}"
            return result
        result["not_after"] = cert.get("notAfter")
        issuer = cert.get("issuer", [])
        parts = []
        for rdn in issuer:
            for key, value in rdn:
                parts.append(f"{key}={value}")
        result["issuer"] = ", ".join(parts) if parts else None
        return result
