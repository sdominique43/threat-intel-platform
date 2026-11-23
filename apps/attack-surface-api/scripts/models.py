"""Shared request/response shapes for the Attack Surface API.

Kept in one place so the scanner, the report builder, and the API wiring
all speak the same language without importing each other.
"""

from pydantic import BaseModel


class ScanRequest(BaseModel):
    domain: str


class SubdomainSection(BaseModel):
    subdomains: list[str] = []
    count: int = 0
    truncated: bool = False
    error: str | None = None


class DnsSection(BaseModel):
    a: list[str] = []
    aaaa: list[str] = []
    cname: list[str] = []
    mx: list[str] = []
    txt: list[str] = []
    ns: list[str] = []
    error: str | None = None


class PortResult(BaseModel):
    port: int
    service: str
    ip: str


class HeaderCheck(BaseModel):
    header: str
    status: str  # pass | warn | fail
    detail: str


class HttpResult(BaseModel):
    url: str
    status: int | None = None
    server: str | None = None
    title: str | None = None
    final_url: str | None = None
    headers: dict[str, str] = {}
    header_checks: list[HeaderCheck] = []
    error: str | None = None


class TlsResult(BaseModel):
    host: str
    not_after: str | None = None
    issuer: str | None = None
    error: str | None = None


class ScanReport(BaseModel):
    domain: str
    scanned_at: str
    resolved_ips: list[str] = []
    subdomains: SubdomainSection
    dns: DnsSection
    open_ports: list[PortResult] = []
    ports_error: str | None = None
    http: list[HttpResult] = []
    tls: list[TlsResult] = []
    notes: list[str] = []
