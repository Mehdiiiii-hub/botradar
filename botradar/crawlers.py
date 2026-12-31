"""Is this really Googlebot? Anyone can write its name in a user agent.

Google documents two checks: its published address ranges, and a reverse DNS
lookup confirmed by a forward one.
https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from functools import lru_cache
from pathlib import Path
from typing import Callable

KNOWN = (
    ("Google", re.compile(r"Googlebot|Google-InspectionTool|AdsBot-Google|Mediapartners-Google", re.I),
     (".googlebot.com", ".google.com", ".googleusercontent.com")),
    ("Bing", re.compile(r"bingbot|msnbot|BingPreview", re.I), (".search.msn.com",)),
)


def claimed(ua: str) -> tuple[str, tuple[str, ...]] | None:
    for owner, pattern, domains in KNOWN:
        if pattern.search(ua):
            return owner, domains
    return None


def load_ranges(path: str | Path) -> list:
    """Read a googlebot.json as Google publishes it."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return [ipaddress.ip_network(p.get("ipv4Prefix") or p["ipv6Prefix"]) for p in data["prefixes"]]


@lru_cache(maxsize=4096)
def _reverse(ip: str) -> str:
    return socket.gethostbyaddr(ip)[0]


@lru_cache(maxsize=4096)
def _forward(name: str) -> frozenset[str]:
    return frozenset(info[4][0] for info in socket.getaddrinfo(name, None))


def check(ip: str, ua: str, ranges: list | None = None, dns: bool = False,
          reverse: Callable[[str], str] = _reverse,
          forward: Callable[[str], frozenset[str]] = _forward) -> str:
    """"verified", "impostor", or "" when nothing allows to tell."""
    claim = claimed(ua)
    if claim is None:
        return ""
    owner, domains = claim
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if ranges and owner == "Google":
        return "verified" if any(address in network for network in ranges) else "impostor"
    if dns:
        try:
            name = reverse(ip).rstrip(".").lower()
        except socket.herror:
            return "impostor"          # these companies name all their machines
        except OSError:
            return ""                  # our own network failed: that proves nothing
        if not name.endswith(domains):
            return "impostor"
        try:
            return "verified" if ip in forward(name) else "impostor"
        except OSError:
            return ""
    return ""
