"""Subdomain enumeration via crt.sh certificate transparency (free, no key).

crt.sh publishes every certificate logged to Certificate Transparency.
Asking for "%.<domain>" returns every certificate issued for the domain
or any subdomain of it — a standard, passive way to discover subdomains
without touching the target's own servers.
"""

import httpx

from scripts.http_client import make_client


class CrtShClient:
    """Queries crt.sh and returns a clean, deduped subdomain list."""

    BASE_URL = "https://crt.sh/"
    MAX_SUBDOMAINS = 100

    def __init__(self, timeout: float = 15.0):
        self._timeout = timeout

    def enumerate(self, domain: str) -> tuple[list[str], bool, str | None]:
        """Return (subdomains, truncated, error).

        error is None on success; on any failure the subdomain list is empty
        and the caller reports the section as unavailable — never invented.
        """
        try:
            with make_client(self._timeout) as client:
                resp = client.get(
                    self.BASE_URL,
                    params={"q": f"%.{domain}", "output": "json"},
                )
            resp.raise_for_status()
            rows = resp.json()
        except httpx.HTTPError as exc:
            return [], False, f"crt.sh request failed: {exc}"
        except ValueError:
            # Includes httpx.InvalidURL, which is not an HTTPError, and
            # JSON decoding problems. Either way: the section is
            # unavailable, not a reason to fail the whole scan.
            return [], False, "crt.sh returned a response that was not usable"
        if not isinstance(rows, list):
            return [], False, "crt.sh returned an unexpected response shape"

        names: set[str] = set()
        for row in rows:
            value = row.get("name_value", "") if isinstance(row, dict) else ""
            for name in value.splitlines():
                name = name.strip().lower().rstrip(".")
                if name.startswith("*."):
                    name = name[2:]
                if name and (name == domain or name.endswith("." + domain)):
                    names.add(name)

        ordered = sorted(names)
        truncated = len(ordered) > self.MAX_SUBDOMAINS
        return ordered[: self.MAX_SUBDOMAINS], truncated, None
