"""Put the clues together and give a verdict that can be defended."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.robotparser import RobotFileParser

from . import campaigns, crawlers, rules
from .parse import Log
from .sessions import Session, split

BOT, SUSPECT, DECLARED, NOTHING, SHORT = "robot", "suspect", "declared", "nothing found", "too short"
ORDER = {BOT: 0, SUSPECT: 1, DECLARED: 2, NOTHING: 3, SHORT: 4}


@dataclass
class Finding:
    session: Session
    signals: list[rules.Signal]
    verdict: str
    score: int
    intent: str = ""
    identity: str = ""       # "verified" or "impostor" for a claimed Googlebot


@dataclass
class Visitor:
    """What a reader wants to see: one line per robot, not one per disguise."""

    findings: list[Finding]

    @property
    def first(self) -> Finding:
        return self.findings[0]

    @property
    def requests(self) -> int:
        return sum(len(f.session.hits) for f in self.findings)

    @property
    def pages(self) -> int:
        return sum(len(f.session.pages) for f in self.findings)

    @property
    def addresses(self) -> list[str]:
        return sorted({f.session.ip for f in self.findings})

    @property
    def agents(self) -> list[str]:
        return sorted({str(f.session.agent) for f in self.findings})


@dataclass
class Result:
    log: Log
    site: rules.Site
    findings: list[Finding] = field(default_factory=list)

    @property
    def visitors(self) -> list[Visitor]:
        """Group what comes from the same hand: a swarm, or the visits of one address."""
        groups: dict[tuple, list[Finding]] = {}
        for f in self.findings:
            ids = {s.id for s in f.signals}
            if "MANY_ADDRESSES" in ids:
                key = ("swarm", f.session.ua, *sorted(f.session.fingerprints))
            elif "MANY_AGENTS" in ids:
                key = ("disguises", f.session.ip)
            else:
                key = (f.verdict, f.session.ip, f.session.ua)
            groups.setdefault(key, []).append(f)
        return [Visitor(group) for group in groups.values()]

    def count(self, verdict: str) -> int:
        return sum(1 for v in self.visitors if v.first.verdict == verdict)


def verdict(signals: list[rules.Signal], session: Session) -> tuple[str, int]:
    """One clue never convicts, unless it is a proof by itself."""
    score = min(100, sum(s.points for s in signals))
    if any(s.id == "DECLARED" for s in signals) and not any(s.id == "IMPOSTOR" for s in signals):
        return DECLARED, 100
    if any(s.strong for s in signals) or (score >= 70 and len(signals) >= 2):
        return BOT, score
    if score >= 40:
        return SUSPECT, score
    if len(session.actions) < 5:
        return SHORT, score            # not enough to say anything, so say so
    return NOTHING, score


def analyse(log: Log, traps: tuple[str, ...] = (), robots_txt: str | None = None,
            ranges: list | None = None, dns: bool = False,
            use: tuple = rules.RULES) -> Result:
    robots = None
    if robots_txt is not None:
        robots = RobotFileParser()
        robots.parse(robots_txt.splitlines())
    sessions = split(log)
    site = rules.learn(log, sessions, traps, robots)
    across = campaigns.find(sessions, site) if use is rules.RULES else {}
    result = Result(log, site)
    for session in sessions:
        signals = [s for rule in use if (s := rule(session, site))]
        signals += across.get(id(session), [])
        identity = crawlers.check(session.ip, session.ua, ranges, dns)
        if identity == "impostor":
            owner = crawlers.claimed(session.ua)[0]
            signals.insert(0, rules.Signal("IMPOSTOR", 90, f"it says it is {owner}, but {session.ip} "
                                           f"does not belong to {owner}", strong=True))
        name, score = verdict(signals, session)
        signals.sort(key=lambda s: -s.points)
        result.findings.append(Finding(session, signals, name, score,
                                       rules.intent(signals, session), identity))
    result.findings.sort(key=lambda f: (ORDER[f.verdict], -f.score, -len(f.session.hits)))
    return result
