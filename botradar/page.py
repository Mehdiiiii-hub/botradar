"""The report as one HTML file: no script, no network, nothing to install.

Everything in a log was written by a stranger, sometimes one who hopes that an
analyst will open it in a browser. All of it goes through `safe`, and the page
forbids scripts anyway.
"""

from __future__ import annotations

from html import escape

from .engine import BOT, DECLARED, NOTHING, SUSPECT, Finding, Result, Visitor
from .parse import clean
from .report import lasting, plural, who
from .sessions import kind_of

MAX_VISITORS = 60
MAX_LANES = 12
MAX_TICKS = 500

CSS = """
:root{--paper:#eef2f5;--card:#fff;--ink:#14202b;--soft:#556573;--line:#d3dce3;
--robot:#c01844;--suspect:#955300;--declared:#2352b8;--nothing:#5a6a78}
@media (prefers-color-scheme:dark){:root{--paper:#101820;--card:#18232d;--ink:#e6edf3;--soft:#9fb0bf;
--line:#2c3a47;--robot:#ff7090;--suspect:#e9a94a;--declared:#86a9ff;--nothing:#9fb0bf}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);
font:16px/1.55 "Segoe UI Variable Text","Segoe UI","Avenir Next",system-ui,sans-serif}
main{max-width:62rem;margin:0 auto;padding:3rem 1.25rem 4rem}
h1{font-size:clamp(2rem,5vw,3.1rem);line-height:1.08;letter-spacing:-.02em;margin:0 0 .75rem;font-weight:650;
text-wrap:balance}
h2{font-size:1.3rem;margin:3rem 0 .4rem;font-weight:650}
p{max-width:44rem;margin:.4rem 0}
.soft{color:var(--soft)}
.warn{border-left:4px solid var(--suspect);padding:.2rem 0 .2rem 1rem;margin:1.5rem 0}
article{background:var(--card);border-top:3px solid var(--tone);padding:1.1rem 1.25rem 1rem;margin:1rem 0}
.robot{--tone:var(--robot)}.suspect{--tone:var(--suspect)}
.declared{--tone:var(--declared)}.nothing{--tone:var(--nothing)}
header.v{display:flex;flex-wrap:wrap;gap:.2rem 1rem;align-items:baseline}
header.v h3{margin:0;font-size:1.08rem;font-weight:650;overflow-wrap:anywhere}
header.v .mark{margin-left:auto;color:var(--tone);font-weight:650;white-space:nowrap}
.lane{display:block;width:100%;height:34px;margin:.15rem 0;border-bottom:1px solid var(--line)}
.lanes{margin:.8rem 0 .2rem}
.lanes.many .lane{height:16px}
.lane .p{stroke:var(--tone);stroke-width:2}.lane .a{stroke:var(--soft);stroke-width:1;opacity:.55}
.scale{display:flex;justify-content:space-between;font-size:.82rem;color:var(--soft)}
ul{list-style:none;margin:.9rem 0 0;padding:0}
li{display:grid;grid-template-columns:3rem 1fr;gap:0 .6rem;padding:.3rem 0;border-top:1px solid var(--line)}
li b{font-variant-numeric:tabular-nums;font-weight:650;color:var(--tone);text-align:right}
li span{overflow-wrap:anywhere}
li small{grid-column:2;color:var(--soft);font-size:.86rem}
table{border-collapse:collapse;width:100%;background:var(--card);margin:.6rem 0}
th,td{text-align:left;padding:.45rem .8rem;border-bottom:1px solid var(--line);vertical-align:top;
overflow-wrap:anywhere}
th{font-weight:650}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.pair{display:grid;grid-template-columns:repeat(auto-fit,minmax(18rem,1fr));gap:1rem}
@media (max-width:32rem){header.v .mark{margin-left:0}}
"""


def safe(text: object, limit: int = 200) -> str:
    return escape(clean(str(text), limit), quote=True)


def lane(finding: Finding, start: float, span: float) -> str:
    """One tick per request: tall for a page, short for what the page loads."""
    hits = finding.session.hits
    if len(hits) > MAX_TICKS:
        hits = [hits[i * len(hits) // MAX_TICKS] for i in range(MAX_TICKS)]
    ticks = []
    for hit in hits:
        x = 4 + 992 * (hit.ts - start) / span if span else 500
        page = kind_of(hit.path) == "page"
        ticks.append(f'<line class="{"p" if page else "a"}" x1="{x:.1f}" x2="{x:.1f}" '
                     f'y1="{2 if page else 20}" y2="34" vector-effect="non-scaling-stroke"/>')
    label = f"{plural(len(finding.session.pages), 'page')} over {lasting(finding.session.duration)}"
    return (f'<svg class="lane" viewBox="0 0 1000 34" preserveAspectRatio="none" role="img" '
            f'aria-label="{label}">{"".join(ticks)}</svg>')


def lanes(findings: list[Finding]) -> str:
    start = min(f.session.start for f in findings)
    span = max(f.session.end for f in findings) - start
    drawn = "".join(lane(f, start, span) for f in findings[:MAX_LANES])
    more = f", first {MAX_LANES} of {len(findings)} visits" if len(findings) > MAX_LANES else ""
    return (f'<div class="lanes{" many" if len(findings) > 2 else ""}">{drawn}</div>'
            f'<div class="scale"><span>0</span><span>{lasting(span)}{more}</span></div>')


def card(visitor: Visitor) -> str:
    f = visitor.first
    agent, place = who(visitor)
    tone = {BOT: "robot", SUSPECT: "suspect", DECLARED: "declared"}.get(f.verdict, "nothing")
    clues = "".join(
        f"<li><b>+{s.points}</b><span>{safe(s.evidence, 300)}</span>"
        + (f"<small>Unless it is {safe(s.innocent)}.</small>" if s.innocent else "") + "</li>"
        for s in f.signals)
    if len(visitor.findings) > 1:
        clues = f"<li><b></b><span class=soft>Clues of the first of its {len(visitor.findings)} visits:</span></li>" + clues
    aim = f'<p>Looks like {safe(f.intent)}.</p>' if f.intent else ""
    return (f'<article class="{tone}"><header class="v"><h3>{safe(agent)}</h3>'
            f'<span class="soft">{safe(place)}, {plural(visitor.requests, "request")}</span>'
            f'<span class="mark">{safe(f.verdict)}, {f.score} of 100</span></header>{aim}'
            f'{lanes(visitor.findings)}<ul>{clues}</ul></article>')


def example(title: str, finding: Finding, tone: str) -> str:
    return (f'<article class="{tone}"><header class="v"><h3>{title}</h3></header>'
            f'{lanes([finding])}</article>')


def reading_guide(result: Result) -> str:
    timers = [f for f in result.findings if any(s.id == "METRONOME" for s in f.signals)]
    quiet = [f for f in result.findings if f.verdict == NOTHING and len(f.session.pages) >= 8]
    if not timers or not quiet:
        return ""
    quietest = max(quiet, key=lambda f: len(f.session.pages))
    return ("<h2>How to read the strips</h2><p>Each line is a request, from the first to the last. "
            "Tall lines are pages, short ones are the images and styles a page loads. "
            "Both strips come from this log.</p><div class=pair>"
            + example("A timer", timers[0], "robot")
            + example("A visit where nothing was found", quietest, "nothing") + "</div>")


def render(result: Result, name: str) -> str:
    log, visitors = result.log, result.visitors
    flagged = [v for v in visitors if v.first.verdict in (BOT, SUSPECT)]
    declared = [v for v in visitors if v.first.verdict == DECLARED]
    robots, suspects = result.count(BOT), result.count(SUSPECT)
    title = (f"{plural(robots, 'robot')} in disguise" if robots else
             f"No robot in disguise, {plural(suspects, 'suspect')}" if suspects else
             "No robot in disguise was found")
    parts = [f"<h1>{title}</h1>",
             f"<p>{plural(len(log.hits), 'request')} over {lasting(log.span)} in {safe(name)}. "
             f"{plural(suspects, 'suspect')} to look at, {plural(len(declared), 'declared robot')}, "
             f"{result.count(NOTHING)} with nothing found, "
             f"{result.count('too short')} too short to judge.</p>"]
    if log.clock_problem:
        parts.append(f"<p class=warn>The clock of this log is wrong: {safe(log.clock_problem)}. "
                     "Everything based on time was switched off, and the strips below mean nothing.</p>")
    else:
        parts.append(reading_guide(result))
    if flagged:
        parts.append("<h2>Visitors to look at</h2><p class=soft>The number is the weight of each clue. It takes two "
                     "to call a visitor a robot. Rule out the innocent explanations before blocking anyone.</p>")
        parts += [card(v) for v in flagged[:MAX_VISITORS]]
        if len(flagged) > MAX_VISITORS:
            parts.append(f"<p class=soft>{len(flagged) - MAX_VISITORS} more are in the JSON export.</p>")
    if declared:
        totals: dict[str, list[int]] = {}
        for v in declared:
            row = totals.setdefault(v.first.session.agent.name, [0, 0])
            row[0] += len(v.addresses)
            row[1] += v.requests
        rows = "".join(f"<tr><td>{safe(agent, 60)}<td class=n>{a}<td class=n>{r}"
                       for agent, (a, r) in sorted(totals.items(), key=lambda t: -t[1][1])[:25])
        parts.append("<h2>Robots that say so</h2><p class=soft>A signature is only a claim. Add --crawler-ranges "
                     "or --dns to check the ones that say they are Google or Bing.</p>"
                     f"<table><tr><th>Name<th class=n>Addresses<th class=n>Requests{rows}</table>")
    if result.site.skipped:
        rows = "".join(f"<tr><td>{safe(a)}<td>{safe(b, 300)}" for a, b in result.site.skipped)
        parts.append(f"<h2>What was not checked</h2><table>{rows}</table>")
    parts.append("<h2>What this cannot see</h2><p>\u201cNothing found\u201d does not mean \u201chuman\u201d. A patient "
                 "robot that drives a real browser leaves an ordinary log. Telling them apart takes more than a "
                 "log: what happens inside the page, or an account history.</p>")
    policy = "default-src 'none'; style-src 'unsafe-inline'"
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>BotRadar: {title}</title><style>{CSS}</style></head><body><main>"
            f"{''.join(parts)}</main></body></html>")
