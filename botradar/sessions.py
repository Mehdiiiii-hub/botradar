"""Group requests into visits."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cached_property
from urllib.parse import urlsplit

from .agents import Agent, identify
from .parse import Hit, Log

PAUSE = 30 * 60          # half an hour of silence ends a visit
PAUSE_BAD_CLOCK = 2 * 3600   # when only the hour of each request can be believed
ASSETS = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|otf|eot|"
    r"mp[34]|webm|ogg|webmanifest)$", re.I)


# What a page asks in the background. Counting these as pages read would turn
# every user of a modern web app into a very fast robot.
CALLS = re.compile(r"^/(?:[\w-]+/)?(?:api|graphql|ajax|rest|_next/data|socket\.io)(?:/|$)|\.json$", re.I)


def kind_of(path: str) -> str:
    """"asset", "call" (both sent by the page itself), "robots" or "page"."""
    bare = path.split("?", 1)[0].split("#", 1)[0]
    if bare.lower() == "/robots.txt":
        return "robots"
    if ASSETS.search(bare):
        return "asset"
    return "call" if CALLS.search(bare) else "page"


@dataclass
class Session:
    ip: str
    ua: str
    hits: list[Hit] = field(default_factory=list)

    @cached_property
    def agent(self) -> Agent:
        return identify(self.ua)

    @cached_property
    def actions(self) -> list[Hit]:
        """Everything somebody had to decide: opening a page, sending a form.

        A 206 is a piece of a file already opened. A browser showing one PDF asks
        for dozens of them in a second, and its reader only clicked once.
        """
        return [h for h in self.hits if kind_of(h.path) == "page" and h.status != 206]

    @cached_property
    def pages(self) -> list[Hit]:
        return [h for h in self.actions if h.method != "POST"]

    @cached_property
    def assets(self) -> list[Hit]:
        return [h for h in self.hits if kind_of(h.path) == "asset"]

    @cached_property
    def fingerprints(self) -> set[str]:
        return {h.ja4 for h in self.hits if h.ja4}

    @property
    def start(self) -> float:
        return self.hits[0].ts

    @property
    def end(self) -> float:
        return self.hits[-1].ts

    @property
    def duration(self) -> float:
        return self.end - self.start

    @cached_property
    def gaps(self) -> list[float]:
        """Seconds between one action and the next."""
        times = [h.ts for h in self.actions]
        return [b - a for a, b in zip(times, times[1:])]


def referer_path(referer: str) -> str:
    try:
        parts = urlsplit(referer)
    except ValueError:
        return ""
    return (parts.path or "/") if parts.netloc else ""


def split(log: Log) -> list[Session]:
    """One visit is one address with one user agent, without a long silence."""
    pause = PAUSE_BAD_CLOCK if log.clock_problem else PAUSE
    open_visits: dict[tuple[str, str], Session] = {}
    done: list[Session] = []
    for hit in log.hits:
        key = (hit.ip, hit.ua)
        visit = open_visits.get(key)
        if visit is None or hit.ts - visit.end > pause:
            visit = open_visits[key] = Session(hit.ip, hit.ua)
            done.append(visit)
        visit.hits.append(hit)
    return done


def by_address(sessions: list[Session]) -> dict[str, list[Session]]:
    groups: dict[str, list[Session]] = defaultdict(list)
    for session in sessions:
        groups[session.ip].append(session)
    return groups
