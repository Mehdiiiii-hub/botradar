"""Say it in a terminal, or to another program."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Iterator

from . import __version__
from .engine import BOT, DECLARED, NOTHING, SHORT, SUSPECT, Result, Visitor
from .parse import clean


def plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def lasting(seconds: float) -> str:
    if seconds < 90:
        return f"{seconds:.0f} s"
    if seconds < 90 * 60:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.0f} h" if seconds < 72 * 3600 else f"{seconds / 86400:.0f} days"


def who(visitor: Visitor) -> tuple[str, str]:
    """Name and address, short enough for one line."""
    agents, addresses = visitor.agents, visitor.addresses
    name = clean(agents[0], 40) if len(agents) == 1 else f"{len(agents)} different browsers"
    place = addresses[0] if len(addresses) == 1 else f"{len(addresses)} addresses"
    return name, clean(place, 45)


def summary(result: Result) -> str:
    counts = {v: result.count(v) for v in (BOT, SUSPECT, DECLARED, NOTHING, SHORT)}
    return (f"{plural(counts[BOT], 'robot')} in disguise, {plural(counts[SUSPECT], 'suspect')}, "
            f"{plural(counts[DECLARED], 'declared robot')}, "
            f"{counts[NOTHING]} with nothing found, {counts[SHORT]} too short to judge")


def text(result: Result, name: str, limit: int | None = 20) -> str:
    log = result.log
    out = [f"BotRadar {__version__}  {clean(name)}",
           f"{plural(len(log.hits), 'request')} over {lasting(log.span)}"
           + (f", {plural(len(log.unreadable), 'unreadable line')}" if log.unreadable else ""),
           summary(result), ""]
    if log.clock_problem:
        out += [f"! The clock of this log is wrong: {log.clock_problem}.",
                "! Everything based on time is switched off.", ""]
    shown = [v for v in result.visitors if v.first.verdict in (BOT, SUSPECT)]
    for visitor in shown[:limit]:
        f = visitor.first
        agent, place = who(visitor)
        out.append(f"{f.verdict:8}{f.score:3}  {place:17} {agent}, {plural(visitor.requests, 'request')}")
        if f.intent:
            out.append(f"{'':13}{f.intent}")
        if len(visitor.findings) > 1:
            out.append(f"{'':13}{len(visitor.findings)} visits, clues of the first one:")
        for signal in f.signals:
            out.append(f"{'':13}{signal.points:+3}  {clean(signal.evidence, 200)}")
            if signal.innocent:
                out.append(f"{'':18}unless it is {signal.innocent}")
        out.append("")
    if limit is not None and len(shown) > limit:
        out += [f"... and {len(shown) - limit} more (--all)", ""]
    if result.site.skipped:
        out.append("Not checked in this log:")
        out += [f"  {what}: {why}" for what, why in result.site.skipped]
        out.append("")
    out.append("\u201cNothing found\u201d is not \u201chuman\u201d: a patient robot in a real browser leaves an ordinary log.")
    return "\n".join(out)


def json_lines(result: Result) -> Iterator[str]:
    """One event per visit, ready for a SIEM. Values are left as the client sent them."""
    for f in result.findings:
        s = f.session
        yield json.dumps({
            "timestamp": datetime.fromtimestamp(s.start, timezone.utc).isoformat(),
            "source": "botradar", "verdict": f.verdict, "score": f.score, "intent": f.intent,
            "srcip": s.ip, "user_agent": s.ua, "claims_to_be": str(s.agent), "identity": f.identity,
            "ja4": sorted(s.fingerprints), "requests": len(s.hits), "pages": len(s.pages),
            "duration_s": round(s.duration, 3), "first_line": s.hits[0].line,
            "signals": [{"id": x.id, "points": x.points, "evidence": x.evidence} for x in f.signals],
        }, ensure_ascii=True)
