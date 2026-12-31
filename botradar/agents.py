"""What a user agent claims to be. It is only ever a claim."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

TOOLS = re.compile(
    r"\b(curl|wget|python-requests|python-urllib|python-httpx|aiohttp|httpx|scrapy|"
    r"go-http-client|okhttp|apache-httpclient|java|libwww-perl|lwp|ruby|guzzlehttp|"
    r"node-fetch|axios|undici|postmanruntime|insomnia|httpie|apt-http|chef client|"
    r"headlesschrome|phantomjs|selenium|playwright|puppeteer|"
    r"nikto|sqlmap|nmap|masscan|zgrab|gobuster|dirbuster|ffuf|feroxbuster|wpscan|nuclei)\b",
    re.I)
# "Cubot" is a brand of phones: its owners are people.
CRAWLERS = re.compile(
    r"(?<!cu)bot\b|bot[/;_-]|crawl|spider|slurp|archiver|feedparser|feedburner|feedfetcher|"
    r"\brss\b|\bsubscribers?\b|monitor|uptime|\+https?://|facebookexternalhit|"
    r"ezooms|mediapartners", re.I)
NAMED = re.compile(r"([A-Za-z][\w.\- !]*?(?:bot|spider|crawler|slurp)[\w\-]*)", re.I)
IOS = re.compile(r"\b(iPhone|iPad|iPod)\b")
BROWSERS = (  # order matters: Edge and Opera also say "Chrome", Chrome says "Safari"
    ("Edge", re.compile(r"\bEdg(?:e|A|iOS)?/(\d+)")),
    ("Opera", re.compile(r"\bOPR/(\d+)")),
    ("Firefox", re.compile(r"\b(?:Firefox|FxiOS)/(\d+)")),
    ("Chrome", re.compile(r"\b(?:Chrome|CriOS|Chromium)/(\d+)")),
    ("Safari", re.compile(r"\bVersion/(\d+)[\d.]* (?:Mobile(?:/\S+)? )?Safari/")),
    ("Internet Explorer", re.compile(r"\bMSIE (\d+)|Trident/[^)]*\brv:(\d+)")),
)
# First versions that offer both TLS 1.3 and HTTP/2 by default.
MODERN = {"Edge": 79, "Opera": 57, "Firefox": 63, "Chrome": 70, "Safari": 13}


@dataclass(frozen=True)
class Agent:
    kind: str       # "none", "tool", "crawler", "browser" or "other"
    name: str
    version: int = 0
    engine: str = ""

    @property
    def modern(self) -> bool:
        return self.kind == "browser" and self.version >= MODERN.get(self.name, 10 ** 6)

    @property
    def declared(self) -> bool:
        return self.kind in ("tool", "crawler")

    def __str__(self) -> str:
        return f"{self.name} {self.version}" if self.version else self.name


@lru_cache(maxsize=65536)
def identify(ua: str) -> Agent:
    if not ua.strip():
        return Agent("none", "no user agent")
    tool = TOOLS.search(ua)
    if tool:
        return Agent("tool", tool[1])
    if CRAWLERS.search(ua):
        named = NAMED.search(ua)
        return Agent("crawler", (named[1] if named else re.split(r"[/(;]", ua)[0]).strip()[:40])
    for name, pattern in BROWSERS:
        match = pattern.search(ua)
        if match:
            version = int(next(g for g in match.groups() if g))
            # On an iPhone every browser is Safari underneath, TLS included.
            engine = ("webkit" if IOS.search(ua) or name == "Safari" else
                      "gecko" if name == "Firefox" else
                      "trident" if name == "Internet Explorer" else "chromium")
            return Agent("browser", name, version, engine)
    return Agent("other", ua.split("/")[0].split(" ")[0][:40] or "unknown")
