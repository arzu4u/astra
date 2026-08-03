"""IOC extraction from already-extracted strings. No network requests are made."""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, Iterable, List
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s\"'<>]{4,}", re.I)
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b", re.I)
DOMAIN_RE = re.compile(
    r'(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?![.\w])',
    re.I,
)


def _unique(values: Iterable[str], limit: int = 500) -> List[str]:
    seen = set()
    out = []
    for value in values:
        value = value.strip().rstrip(".,;:)")
        if value and value not in seen:
            seen.add(value)
            out.append(value)
            if len(out) >= limit:
                break
    return out


def _valid_domain(domain: str) -> bool:
    """Return True if domain is plausible; exclude common executable extensions."""
    domain_lower = domain.lower()
    # Exclude extensions that are not TLDs
    if domain_lower.endswith(('.exe', '.dll', '.sys', '.bat', '.cmd', '.ps1', '.vbs', '.js')):
        return False
    # Must have at least one dot and at least 2 characters after it
    if '.' not in domain:
        return False
    tld = domain.split('.')[-1]
    if len(tld) < 2 or len(domain) > 253:
        return False
    # Optionally, avoid single‑letter TLDs (rare)
    if len(tld) < 2:
        return False
    return True


def extract_iocs(strings: Dict[str, List[str]]) -> Dict[str, List[str]]:
    text = "\n".join(strings.get("ascii", []) + strings.get("utf16le", []))
    urls = _unique(URL_RE.findall(text))

    ips = []
    for candidate in IP_RE.findall(text):
        try:
            ips.append(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue

    domains = list(DOMAIN_RE.findall(text))
    # Filter domains using the helper
    domains = [d.lower() for d in domains if _valid_domain(d)]

    for url in urls:
        host = urlparse(url).hostname
        if host:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                if _valid_domain(host):
                    domains.append(host.lower())

    return {
        "urls": urls,
        "domains": _unique(domains),
        "ips": _unique(ips),
        "emails": _unique(EMAIL_RE.findall(text)),
    }