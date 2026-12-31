"""One robot can wear many faces. These clues only appear across visits."""

from __future__ import annotations

from collections import defaultdict

from .rules import Signal, Site
from .sessions import Session, by_address


def many_agents(sessions: list[Session], site: Site) -> dict[int, Signal]:
    """One address, a new browser every few requests, and never an image.

    A school or a phone operator also shows many browsers behind one address.
    The difference is that real browsers load the page they show.
    """
    found: dict[int, Signal] = {}
    if not site.has_assets:
        return found
    for ip, group in by_address(sessions).items():
        browsers = [s for s in group if s.agent.kind == "browser" and s.pages]
        names = {s.ua for s in browsers}
        bare = [s for s in browsers if not s.assets]
        if len(names) >= 5 and len(bare) >= 0.8 * len(browsers):
            signal = Signal("MANY_AGENTS", 45, f"its address used {len(names)} different browsers "
                            f"and {len(bare)} of {len(browsers)} never loaded an image",
                            "a shared address where images are cached by a proxy")
            found.update({id(s): signal for s in bare})
    return found


def many_addresses(sessions: list[Session], site: Site) -> dict[int, Signal]:
    """Many addresses that share the work and never do the same page twice.

    Each visit is small enough to look innocent. Together they walk through
    the site without overlap, which strangers do not do.
    """
    found: dict[int, Signal] = {}
    if not site.has_assets:
        return found
    teams: dict[tuple, list[Session]] = defaultdict(list)
    for session in sessions:
        if session.agent.kind == "browser" and session.pages and not session.assets:
            teams[(session.ua, tuple(sorted(session.fingerprints)))].append(session)
    for team in teams.values():
        addresses = {s.ip for s in team}
        pages = [h.path for s in team for h in s.pages]
        if len(addresses) < 5 or len(pages) < 20:
            continue
        repeated = 1 - len(set(pages)) / len(pages)
        if repeated <= 0.1:
            signal = Signal("MANY_ADDRESSES", 45, f"{len(addresses)} addresses with the same browser "
                            f"took {len(pages)} pages and repeated {repeated:.0%} of them",
                            "a popular browser version on a very large site")
            found.update({id(s): signal for s in team})
    return found


def find(sessions: list[Session], site: Site) -> dict[int, list[Signal]]:
    signals: dict[int, list[Signal]] = defaultdict(list)
    for rule in (many_agents, many_addresses):
        for key, signal in rule(sessions, site).items():
            signals[key].append(signal)
    return signals
