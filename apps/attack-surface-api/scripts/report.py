"""Orchestrates a scan: validates the domain, runs each source, builds the report.

Design rule: a source that fails does not fail the scan. Each section
carries its own error, the report keeps whatever did work, and nothing
is ever invented to fill a gap.
"""

import ipaddress
import re
from datetime import datetime, timezone

from scripts.crtsh_client import CrtShClient
from scripts.dns_client import DnsClient
from scripts.headers import grade_headers
from scripts.models import (DnsSection, HttpResult, PortResult, ScanReport,
                            SubdomainSection, TlsResult)
from scripts.scanner import HttpTlsChecker, PortScanner

_DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$"
)


def normalize_domain(raw: str) -> str:
    """Clean user input into a bare domain, or raise ValueError.

    Strips a scheme, path, port, and leading www. Rejects empty input,
    IP addresses, and anything that is not a plain domain name.
    """
    if raw is None:
        raise ValueError("domain is required")
    domain = raw.strip().lower()
    for prefix in ("https://", "http://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]
    domain = domain.split("/")[0].split(":")[0].split("?")[0]
    if domain.startswith("www."):
        domain = domain[4:]
    domain = domain.rstrip(".")
    if not domain:
        raise ValueError("domain is empty")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass  # Not an IP address — that is what we want.
    else:
        raise ValueError("IP addresses are not accepted — enter a domain name")
    if not _DOMAIN_RE.match(domain):
        raise ValueError(f"'{domain}' is not a valid domain name")
    return domain


def _fetch_http(http_tls: HttpTlsChecker, url: str) -> HttpResult:
    """Fetch a page and grade its security headers when the fetch worked."""
    data = http_tls.fetch_http(url)
    if not data.get("error"):
        data["header_checks"] = grade_headers(
            data.get("headers") or {}, data.get("final_url") or data["url"])
    return HttpResult(**data)


class AttackSurfaceScanner:
    """Runs every source for a domain and assembles the ScanReport."""

    def __init__(self, crtsh=None, dns=None, ports=None, http_tls=None):
        self._crtsh = crtsh or CrtShClient()
        self._dns = dns or DnsClient()
        self._ports = ports or PortScanner()
        self._http_tls = http_tls or HttpTlsChecker()

    def scan(self, raw_domain: str) -> ScanReport:
        domain = normalize_domain(raw_domain)
        notes: list[str] = []

        subdomains, truncated, sub_error = self._crtsh.enumerate(domain)
        if sub_error:
            notes.append(f"Subdomain enumeration unavailable: {sub_error}")

        records, dns_error = self._dns.lookup(domain)
        if dns_error:
            notes.append(f"DNS lookup partial failure: {dns_error}")

        ips = records.get("a", []) + records.get("aaaa", [])

        open_ports: list[PortResult] = []
        ports_error = None
        if ips:
            open_ports = [PortResult(**p) for p in self._ports.scan(ips)]
        else:
            ports_error = "No A/AAAA records resolved; port scan skipped."

        http_results: list[HttpResult] = []
        tls_results: list[TlsResult] = []
        open_port_numbers = {p.port for p in open_ports}
        if 80 in open_port_numbers:
            http_results.append(
                _fetch_http(self._http_tls, f"http://{domain}/"))
        if 443 in open_port_numbers:
            http_results.append(
                _fetch_http(self._http_tls, f"https://{domain}/"))
            tls_results.append(TlsResult(**self._http_tls.get_tls(domain)))

        return ScanReport(
            domain=domain,
            scanned_at=datetime.now(timezone.utc).isoformat(),
            resolved_ips=ips,
            subdomains=SubdomainSection(
                subdomains=subdomains, count=len(subdomains),
                truncated=truncated, error=sub_error),
            dns=DnsSection(**records, error=dns_error),
            open_ports=open_ports,
            ports_error=ports_error,
            http=http_results,
            tls=tls_results,
            notes=notes,
        )
