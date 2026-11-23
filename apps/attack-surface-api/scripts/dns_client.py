"""DNS lookups via dnspython.

Queries the six record types that matter for an attack-surface sketch:
A / AAAA (where the domain actually lives), CNAME (aliases), MX (mail),
TXT (SPF/DKIM/verification records), NS (name servers). A record type
with no answer is an empty list, not an error; only resolver-level
failures (timeout, refused, no resolver) surface as an error string.

Fallback: some sandboxes and corporate networks block raw UDP/53, so
dnspython cannot reach any nameserver. When the A/AAAA lookups fail
that way, the system resolver (socket.getaddrinfo) is tried instead —
it uses the OS's own resolution path, which usually still works. Only
A/AAAA can come from that path; the other types stay unavailable and
the error string says so.
"""

import socket

import dns.exception
import dns.resolver


class DnsClient:
    """Resolves DNS records for a domain, one type at a time."""

    RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS"]

    def __init__(self, timeout: float = 5.0):
        try:
            self._resolver = dns.resolver.Resolver()
        except dns.resolver.NoResolverConfiguration:
            # No nameservers configured (e.g. minimal container): fall back
            # to a public resolver rather than failing every lookup.
            self._resolver = dns.resolver.Resolver(configure=False)
            self._resolver.nameservers = ["8.8.8.8"]
        self._resolver.lifetime = timeout

    def lookup(self, domain: str) -> tuple[dict[str, list[str]], str | None]:
        """Return (records, error). records maps lowercase type -> values."""
        records: dict[str, list[str]] = {}
        errors: list[str] = []
        for rtype in self.RECORD_TYPES:
            try:
                answer = self._resolver.resolve(domain, rtype)
                values: list[str] = []
                for rdata in answer:
                    if rtype == "MX":
                        values.append(str(rdata.exchange).rstrip("."))
                    elif rtype == "TXT":
                        values.append(
                            b"".join(rdata.strings).decode("utf-8", "replace")
                        )
                    else:
                        values.append(str(rdata).rstrip("."))
                records[rtype.lower()] = sorted(set(values))
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                records[rtype.lower()] = []
            except dns.exception.DNSException as exc:
                records[rtype.lower()] = []
                errors.append(f"{rtype}: {exc}")
        if not records["a"] and not records["aaaa"]:
            # Raw DNS was blocked; try the system resolver for A/AAAA.
            try:
                infos = socket.getaddrinfo(domain, None)
            except socket.gaierror:
                infos = []
            a = sorted({info[4][0] for info in infos
                        if info[0] == socket.AF_INET})
            aaaa = sorted({info[4][0] for info in infos
                           if info[0] == socket.AF_INET6})
            if a or aaaa:
                records["a"], records["aaaa"] = a, aaaa
                errors.append("A/AAAA resolved via system resolver "
                              "(raw DNS lookups blocked)")
        return records, ("; ".join(errors) if errors else None)
