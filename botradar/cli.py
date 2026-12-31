"""python -m botradar access.log"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from pathlib import Path

from . import __version__, crawlers, page, report
from .engine import analyse
from .parse import open_log, read


def options(arguments: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="botradar", description="Find the robots in a web server log, and show why.")
    parser.add_argument("log", help="access log, plain or .gz: Nginx/Apache combined, or JSON lines (- for stdin)")
    parser.add_argument("--html", type=Path, metavar="FILE", help="write the visual report")
    parser.add_argument("--json", type=Path, metavar="FILE", help="write one JSON event per visit, for a SIEM")
    parser.add_argument("--all", action="store_true", help="show every flagged visitor, not the first 20")
    parser.add_argument("--trap", action="append", default=[], metavar="PATH",
                        help="a page linked where no human can see it (can be repeated)")
    parser.add_argument("--robots", type=Path, metavar="FILE", help="the robots.txt of the site")
    parser.add_argument("--trusted-proxy", action="append", default=[], metavar="CIDR",
                        help="your own proxy: only then is X-Forwarded-For believed (JSON logs)")
    parser.add_argument("--crawler-ranges", type=Path, metavar="FILE",
                        help="googlebot.json as published by Google, to unmask false Googlebots")
    parser.add_argument("--dns", action="store_true",
                        help="check claimed Google and Bing robots by DNS (sends their addresses to your resolver)")
    parser.add_argument("--version", action="version", version=f"botradar {__version__}")
    return parser.parse_args(arguments)


def main(arguments: list[str] | None = None) -> int:
    asked = options(arguments)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        trusted = [ipaddress.ip_network(p, strict=False) for p in asked.trusted_proxy]
        robots = asked.robots.read_text(encoding="utf-8", errors="replace") if asked.robots else None
        ranges = crawlers.load_ranges(asked.crawler_ranges) if asked.crawler_ranges else None
        lines = sys.stdin if asked.log == "-" else open_log(asked.log)
        log = read(lines, trusted)
    except (OSError, ValueError, KeyError) as error:
        print(f"botradar: {error}", file=sys.stderr)
        return 2
    if not log.hits:
        print(f"botradar: no request found in {asked.log}. Expected the Nginx/Apache \u201ccombined\u201d "
              "format, or one JSON object per line.", file=sys.stderr)
        return 2
    result = analyse(log, tuple(asked.trap), robots, ranges, asked.dns)
    name = "standard input" if asked.log == "-" else Path(asked.log).name
    written = []
    try:
        # Files first: `botradar log --html report.html | head` must still write the report.
        if asked.json:
            asked.json.write_text("".join(f"{line}\n" for line in report.json_lines(result)), encoding="utf-8")
            written.append(f"JSON: {asked.json}")
        if asked.html:
            asked.html.write_text(page.render(result, name), encoding="utf-8")
            written.append(f"Report: {asked.html}")
    except OSError as error:
        print(f"botradar: {error}", file=sys.stderr)
        return 2
    try:
        print("\n".join([report.text(result, name, None if asked.all else 20), *written]), flush=True)
    except OSError:                 # whoever was reading stopped, as `head` does
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0
