"""How good are the behaviour clues when nobody tells them the answer?

Real logs come without labels, with one exception: honest robots sign their
visits. This script hides the user agent from the rules, lets them judge on
behaviour alone, and then uses the signatures to mark the exam.

    python evaluation/evaluate.py apache_logs
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from botradar import engine, rules          # noqa: E402
from botradar.parse import open_log, read   # noqa: E402

FOUND = (engine.BOT, engine.SUSPECT)


def share(part: int, total: int) -> str:
    return f"{part}/{total} ({part / total:.0%})" if total else "0/0"


def main(path: str) -> None:
    log = read(open_log(path))
    blind = engine.analyse(log, use=rules.BLIND_RULES)
    print(f"{len(log.hits)} requests, {len(blind.findings)} visits")
    if log.clock_problem:
        print(f"clock: {log.clock_problem}\n       rhythm, speed and duration are switched off")

    for least in (1, 5, 10, 20):
        signed = [f for f in blind.findings
                  if f.session.agent.declared and len(f.session.pages) >= least]
        print(f"\nsigned robots with at least {least} pages: {len(signed)} visits")
        print(f"  called robot            {share(sum(f.verdict == engine.BOT for f in signed), len(signed))}")
        print(f"  called robot or suspect {share(sum(f.verdict in FOUND for f in signed), len(signed))}")

    signed = [f for f in blind.findings if f.session.agent.declared and len(f.session.pages) >= 5]
    print("\nclues that fired on signed robots (5 pages or more):")
    for name, count in Counter(s.id for f in signed for s in f.signals).most_common():
        print(f"  {name:12} {share(count, len(signed))}")

    print("\nmissed (5 pages or more):")
    missed = Counter(f.session.agent.name for f in signed if f.verdict not in FOUND)
    for name, count in missed.most_common(12):
        print(f"  {count:3}  {name}")

    browsers = [f for f in blind.findings
                if f.session.agent.kind == "browser" and len(f.session.pages) >= 5]
    flagged = [f for f in browsers if f.verdict in FOUND]
    print(f"\nvisits that say they are a browser (5 pages or more): {len(browsers)}, "
          f"flagged: {len(flagged)}")
    print("these have no label: they were read one by one, see docs/EVALUATION.md")
    for f in flagged:
        host = ".".join(f.session.ip.split(".")[:2]) + ".x.x"
        print(f"  {f.verdict:8} {host:12} {len(f.session.pages):3} pages  {f.session.agent}  "
              f"{', '.join(s.id for s in f.signals)}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
