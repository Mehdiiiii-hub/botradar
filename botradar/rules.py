"""The clues. Each one is a measurement, a weight, and an innocent explanation.

No clue is enough alone (see `verdict` in engine.py). The `innocent` text is
what an analyst should rule out before blocking anybody, so it is shown next
to the evidence and not hidden in the documentation.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from statistics import median, quantiles
from urllib.parse import unquote
from urllib.robotparser import RobotFileParser

from . import ja4 as ja4_module
from .agents import identify
from .parse import Log
from .sessions import Session, kind_of, referer_path


@dataclass(frozen=True)
class Signal:
    id: str
    points: int
    evidence: str
    innocent: str = ""
    strong: bool = False      # true only when the clue is a proof by itself


@dataclass
class Site:
    """What is normal on this site, learned from the log itself."""

    log: Log
    traps: tuple[str, ...] = ()
    robots: RobotFileParser | None = None
    has_assets: bool = False
    has_referers: bool = False
    http2_share: float = 0.0
    tool_fingerprints: dict[str, str] = field(default_factory=dict)
    engines: dict[str, set[str]] = field(default_factory=dict)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    @property
    def clock_ok(self) -> bool:
        return not self.log.clock_problem


def learn(log: Log, sessions: list[Session], traps: tuple[str, ...] = (),
          robots: RobotFileParser | None = None) -> Site:
    site = Site(log, traps, robots)
    browsing = [s for s in sessions if s.agent.kind == "browser"]
    # Do pages here ask for images, and do links here send a referer? A few
    # requests that name one of the site's own pages as their origin prove it.
    # It is a fact about the site, so one real browser is enough to learn it.
    own = {h.path.split("?", 1)[0] for s in sessions for h in s.pages if h.status < 400}
    from_pages = Counter(kind_of(h.path) for h in log.hits
                         if h.referer and referer_path(h.referer) in own)
    site.has_assets = from_pages["asset"] >= 3
    site.has_referers = from_pages["page"] >= 3
    protocols = Counter(h.proto for s in browsing for h in s.hits)
    if protocols:
        site.http2_share = (protocols["HTTP/2.0"] + protocols["HTTP/2"] + protocols["HTTP/3.0"]
                            + protocols["HTTP/3"]) / sum(protocols.values())
    engines: dict[str, set[str]] = defaultdict(set)
    for session in sessions:
        for print_ in session.fingerprints:
            if session.agent.kind == "tool":
                site.tool_fingerprints.setdefault(print_, session.agent.name)
            elif session.agent.kind == "browser":
                engines[print_].add(session.agent.engine)
    site.engines = dict(engines)

    if not site.clock_ok:
        site.skipped.append(("rhythm, speed, duration", f"the clock is wrong: {log.clock_problem}"))
    if not site.has_assets:
        site.skipped.append(("pages without images or styles",
                             "no page of this site was seen asking for one (are they on a CDN?)"))
    if not site.has_referers:
        site.skipped.append(("pages without a referer", "no visitor sends one in this log"))
    if not any(s.fingerprints for s in sessions):
        site.skipped.append(("TLS fingerprint", "the log has no JA4 field"))
    if site.http2_share < 0.5:
        site.skipped.append(("old protocol", "most browsers here do not use HTTP/2"))
    if not traps:
        site.skipped.append(("trap page", "none given (--trap)"))
    if robots is None:
        site.skipped.append(("pages closed to robots", "no robots.txt given (--robots)"))
    return site


# -- what the visitor says --------------------------------------------------

def says_so(s: Session, site: Site) -> Signal | None:
    if s.agent.declared:
        what = "a tool" if s.agent.kind == "tool" else "a robot"
        return Signal("DECLARED", 100, f"its user agent names {what}: {s.agent.name}", strong=True)
    if s.agent.kind == "none":
        return Signal("NO_AGENT", 35, "it sends no user agent, and every browser sends one",
                      "a privacy proxy that strips headers")
    return None


# -- when it comes ----------------------------------------------------------

def rhythm(s: Session, site: Site) -> Signal | None:
    """Regular visitors are machines.

    People read one page for three seconds and the next for two minutes. The
    measure is the quartile coefficient of dispersion, (Q3-Q1)/(Q3+Q1): 0 for a
    metronome, around 0.65 for waits that are really random. It ignores the
    extremes, so one coffee break does not hide a machine.
    """
    if not site.clock_ok or len(s.gaps) < 10:
        return None
    middle = median(s.gaps)
    if middle < 3 * site.log.resolution:
        return None                    # too fast for this clock: see `speed`
    q1, _, q3 = quantiles(s.gaps, n=4)
    spread = (q3 - q1) / (q3 + q1) if q3 + q1 else 0.0
    found = f"{len(s.gaps)} pauses, half of them between {q1:.1f} and {q3:.1f} s"
    if spread <= 0.12:
        return Signal("METRONOME", 45, f"{found}: a fixed timer (dispersion {spread:.2f})",
                      "a page that refreshes by itself, or a monitoring probe")
    # 0.33 and 15 pauses: see evaluation/rhythm.py. It catches nine robots in ten
    # that wait "1 to 3 seconds" for about one simulated reader in fifty.
    if spread <= 0.33 and len(s.gaps) >= 15:
        return Signal("NARROW_WAITS", 30, f"{found}: too even for a reader (dispersion {spread:.2f})",
                      "someone flipping through a gallery")
    return None


def speed(s: Session, site: Site) -> Signal | None:
    if not site.clock_ok:
        return None
    # Two times written to the second can be one second closer than they look.
    window = 10 - (site.log.resolution if site.log.resolution >= 1 else 0)
    best, first, times = 0, 0, [h.ts for h in s.pages]
    for last, now in enumerate(times):
        while now - times[first] > window:
            first += 1
        best = max(best, last - first + 1)
    if best >= 8:
        return Signal("SPEED", 50 if best >= 20 else 30, f"{best} pages within 10 seconds",
                      "a browser restoring its tabs")
    return None


def marathon(s: Session, site: Site) -> Signal | None:
    if site.clock_ok and s.duration >= 8 * 3600 and len(s.pages) >= 30:
        return Signal("MARATHON", 30, f"{s.duration / 3600:.0f} hours without a 30-minute break",
                      "a tab left open that refreshes itself")
    return None


# -- what it takes ----------------------------------------------------------

def bare_pages(s: Session, site: Site) -> Signal | None:
    if site.has_assets and len(s.pages) >= 5 and not s.assets:
        return Signal("BARE_PAGES", 30, f"{len(s.pages)} pages and not one image or style",
                      "a text browser, a screen reader, or everything already in cache")
    return None


def no_referer(s: Session, site: Site) -> Signal | None:
    if site.has_referers and len(s.pages) >= 5 and not any(h.referer for h in s.hits):
        return Signal("NO_REFERER", 15, f"{len(s.pages)} pages, none reached from another page",
                      "a browser set to hide where it comes from")
    return None


NUMBER = re.compile(r"\d+")


def counting(s: Session, site: Site) -> Signal | None:
    """/item/1, /item/2, /item/3: nobody browses in numerical order."""
    ids: dict[str, list[int]] = defaultdict(list)
    for hit in s.pages:
        numbers = list(NUMBER.finditer(hit.path))
        if numbers and len(numbers[-1][0]) <= 12:
            last = numbers[-1]
            ids[hit.path[:last.start()] + "{n}" + hit.path[last.end():]].append(int(last[0]))
    for shape, seen in sorted(ids.items(), key=lambda item: -len(item[1])):
        run = longest = 1
        for a, b, c in zip(seen, seen[1:], seen[2:]):
            run = run + 1 if b - a == c - b != 0 else 1
            longest = max(longest, run)
        if longest >= 7:
            return Signal("COUNTING", 35, f"it counts: {longest + 1} pages in a row on {shape}",
                          "someone pressing \u201cnext\u201d many times")
        different = set(seen)
        if len(different) >= 15 and max(different) - min(different) + 1 <= 1.3 * len(different):
            return Signal("COVERAGE", 30, f"it took {len(different)} of the "
                          f"{max(different) - min(different) + 1} numbers of {shape}, out of order",
                          "a very thorough visitor")
    return None


def reads_rules(s: Session, site: Site) -> Signal | None:
    if any(kind_of(h.path) == "robots" for h in s.hits):
        return Signal("ROBOTS_TXT", 25, "it read robots.txt, a file written for robots",
                      "a curious developer")
    return None


def heads(s: Session, site: Site) -> Signal | None:
    count = sum(1 for h in s.hits if h.method == "HEAD")
    if count >= 3:
        return Signal("HEAD", 20, f"{count} HEAD requests, which browsers do not send by themselves",
                      "a link checker or an antivirus working for a person")
    return None


def closed_pages(s: Session, site: Site) -> Signal | None:
    if site.robots is None:
        return None
    closed = {h.path for h in s.pages if not site.robots.can_fetch("*", h.path)}
    if len(closed) >= 2:
        return Signal("CLOSED_PAGES", 15, f"{len(closed)} pages that robots.txt closes to robots",
                      "people may visit them, only robots are asked not to")
    return None


def trapped(s: Session, site: Site) -> Signal | None:
    for hit in s.hits:
        if hit.path.split("?", 1)[0] in site.traps:
            return Signal("TRAP", 60, f"it opened {hit.path}, a link no human can see",
                          "a browser that preloads every link")
    return None


# -- how it speaks ----------------------------------------------------------

INTERCEPTION = "an antivirus or a company proxy that opens TLS and replaces the fingerprint"


def tls(s: Session, site: Site) -> Signal | None:
    """The handshake says who is speaking. The user agent says who it claims to be."""
    if s.agent.kind != "browser" or not s.fingerprints:
        return None
    for print_ in sorted(s.fingerprints):
        if print_ in site.tool_fingerprints:
            return Signal("TLS_OF_A_TOOL", 60,
                          f"it says {s.agent}, but shakes hands exactly like "
                          f"{site.tool_fingerprints[print_]} (same JA4)", INTERCEPTION)
    if s.agent.modern:
        shapes = [x for x in map(ja4_module.shape, s.fingerprints) if x]
        # WebSockets of a real browser offer HTTP/1.1 only, so one good one is enough.
        if shapes and not any(x.modern_browser for x in shapes):
            x = shapes[0]
            missing = "TLS 1.3" if x.tls != "13" else "HTTP/2"
            return Signal("TLS_SHAPE", 45, f"it says {s.agent}, but never offers {missing}, "
                          "which every such browser does", INTERCEPTION)
    for print_ in sorted(s.fingerprints):
        if len(site.engines.get(print_, ())) >= 2:
            names = " and ".join(sorted(site.engines[print_]))
            return Signal("TLS_SHARED", 35, f"{names} browsers share its JA4: one of them is lying",
                          INTERCEPTION)
    return None


def old_protocol(s: Session, site: Site) -> Signal | None:
    if (s.agent.modern and site.http2_share >= 0.5 and len(s.hits) >= 5
            and all(h.proto in ("HTTP/1.0", "HTTP/1.1") for h in s.hits)):
        return Signal("OLD_PROTOCOL", 20, f"it says {s.agent}, but only speaks {s.hits[0].proto} "
                      "on a site where browsers use HTTP/2", "a company proxy")
    return None


# -- what it is after -------------------------------------------------------

PROBES = re.compile(
    r"/\.(?:env|git|svn|aws|ssh|htpasswd|DS_Store)|/wp-(?:login|config|admin)|/xmlrpc\.php|"
    r"/(?:php)?my-?admin|/phpunit|/cgi-bin/|/etc/passwd|/actuator|/server-status|/manager/html|"
    r"/HNAP1|/boaform|/solr/|/_ignition|/shell|/setup\.(?:php|cgi)|\.\./|"
    r"\.(?:sql|bak|old|swp|tar\.gz)(?:$|\?)|\$\{jndi:|<script|union(?:\s|\+|/\*)+select", re.I)
LOGIN = re.compile(r"/(?:log-?in|sign-?in|auth|session|wp-login\.php|xmlrpc\.php|connexion)\b", re.I)


def probes(s: Session, site: Site) -> Signal | None:
    # A page the server does serve is part of the site, whatever its name.
    asked = {unquote(h.path) for h in s.hits
             if not 200 <= h.status < 400 and PROBES.search(unquote(h.path))}
    if len(asked) >= 3:
        shown = ", ".join(sorted(asked)[:3])
        return Signal("PROBES", 45, f"it tried {len(asked)} addresses that only exist on "
                      f"badly configured servers: {shown}", "your own vulnerability scanner")
    return None


def logins(s: Session, site: Site) -> Signal | None:
    tries = [h for h in s.hits if h.method == "POST" and LOGIN.search(h.path)]
    if len(tries) < 10:
        return None
    best = first = 0
    for last, hit in enumerate(tries):
        while hit.ts - tries[first].ts > 300:
            first += 1
        best = max(best, last - first + 1)
    if best < 10 and site.clock_ok:
        return None
    refused = sum(1 for h in tries if h.status in (401, 403, 429))
    return Signal("LOGINS", 45, f"{len(tries)} login attempts, {refused} refused, "
                  f"up to {best} in 5 minutes", "a broken app that retries an old password")


RULES = (says_so, tls, old_protocol, rhythm, speed, marathon, bare_pages, no_referer, counting,
         reads_rules, heads, closed_pages, trapped, probes, logins)
# With these the user agent is not looked at: used to measure the others blind.
BLIND_RULES = tuple(r for r in RULES if r not in (says_so, tls, old_protocol))


def intent(signals: list[Signal], s: Session) -> str:
    """What the robot is doing, in OWASP's vocabulary. Not the same as being a robot."""
    ids = {x.id for x in signals}
    if "LOGINS" in ids:
        return "password guessing (OAT-007/008, ATT&CK T1110)"
    if "PROBES" in ids:
        return "vulnerability scan (OAT-014, ATT&CK T1595.002)"
    if ids & {"COUNTING", "COVERAGE", "MANY_ADDRESSES"} or len({h.path for h in s.pages}) >= 50:
        return "copying content (OAT-011)"
    return ""
