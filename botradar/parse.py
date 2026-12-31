"""Read web server logs: Nginx/Apache "combined" format, or JSON lines.

A log is written by strangers: every path, referer and user agent in it was
chosen by whoever sent the request. Nothing here trusts those strings, and
`clean` must be used before any of them reaches a terminal or a report.
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Iterator

COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ .*?\[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)
REQUEST = re.compile(r"^([A-Z]{3,10}) (\S+)(?: (HTTP/\d(?:\.\d)?))?$")
MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1)}

# The same information has a different name in every server's JSON log.
JSON_NAMES = {
    "time": ("time", "ts", "timestamp", "@timestamp", "time_iso8601", "msec", "time_local"),
    "ip": ("ip", "remote_addr", "client_ip", "remote_ip"),
    "method": ("method", "request_method"),
    "path": ("path", "request_uri", "uri", "url"),
    "proto": ("proto", "server_protocol", "protocol"),
    "status": ("status", "status_code"),
    "size": ("size", "body_bytes_sent", "bytes_sent"),
    "referer": ("referer", "http_referer", "referrer"),
    "ua": ("ua", "http_user_agent", "user_agent"),
    "ja4": ("ja4", "http_ssl_ja4", "ssl_ja4"),
    "xff": ("xff", "http_x_forwarded_for", "x_forwarded_for"),
}


@dataclass(slots=True)
class Hit:
    """One request."""

    ts: float
    ip: str
    method: str
    path: str
    proto: str
    status: int
    size: int
    referer: str
    ua: str
    ja4: str = ""
    line: int = 0


@dataclass
class Log:
    hits: list[Hit] = field(default_factory=list)
    lines: int = 0
    unreadable: list[int] = field(default_factory=list)
    resolution: float = 1.0
    clock_problem: str = ""

    @property
    def span(self) -> float:
        return self.hits[-1].ts - self.hits[0].ts if self.hits else 0.0


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]")


def clean(text: str, limit: int = 120) -> str:
    """Make a string from the log safe to print: no control or bidi characters."""
    text = _CONTROL.sub("\ufffd", text)
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _apache_time(text: str) -> float:
    # 17/May/2015:10:05:03 +0000   (strptime is ten times slower)
    day, month, rest = text.split("/", 2)
    year, hour, minute, tail = rest.split(":", 3)
    second, _, zone = tail.partition(" ")
    offset = timedelta(0)
    if zone:
        sign = -1 if zone[0] == "-" else 1
        offset = sign * timedelta(hours=int(zone[1:3]), minutes=int(zone[3:5]))
    moment = datetime(int(year), MONTHS[month], int(day), int(hour), int(minute),
                      int(second), tzinfo=timezone(offset))
    return moment.timestamp()


def _any_time(value: object) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    if "/" in text:
        return _apache_time(text)
    moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


def real_client(ip: str, forwarded: str, trusted: list) -> str:
    """The visitor's address when the site sits behind a proxy.

    X-Forwarded-For can be typed by anyone, so it is only read when the
    request came from a proxy we were told to trust, and it is read from the
    right: the first address that is not one of our proxies is the last one
    that somebody we trust actually saw.
    """
    def is_ours(address: str) -> bool:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(parsed in network for network in trusted)

    if not trusted or not forwarded or not is_ours(ip):
        return ip
    for candidate in reversed([part.strip() for part in forwarded.split(",")]):
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            return ip
        if not is_ours(candidate):
            return candidate
    return ip


def parse_line(line: str, number: int = 0, trusted: list | None = None) -> Hit | None:
    """One line of log, or None if it is not one."""
    line = line.rstrip("\r\n")
    if line.startswith("{"):
        return _parse_json(line, number, trusted or [])
    match = COMBINED.match(line)
    if not match:
        return None
    try:
        ts = _apache_time(match["time"])
    except (ValueError, KeyError, IndexError):
        return None
    request = REQUEST.match(match["request"])
    # A TLS handshake sent to a plain HTTP port ends up here as raw bytes. It
    # is still a visit, so it is kept with an empty method.
    method, path, proto = request.groups() if request else ("", match["request"], "")
    dash = lambda text: "" if text in (None, "-") else text  # noqa: E731
    return Hit(ts, match["ip"], method, path, proto or "", int(match["status"]),
               0 if match["size"] == "-" else int(match["size"]),
               dash(match["referer"]), dash(match["ua"]), line=number)


def _parse_json(line: str, number: int, trusted: list) -> Hit | None:
    try:
        raw = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(raw, dict):
        return None

    def get(name: str, default: object = "") -> object:
        for key in JSON_NAMES[name]:
            if raw.get(key) not in (None, "", "-"):
                return raw[key]
        return default

    try:
        ts = _any_time(get("time"))
        ip = str(get("ip"))
        if not ip:
            return None
        return Hit(ts, real_client(ip, str(get("xff")), trusted),
                   str(get("method", "")).upper(), str(get("path", "")),
                   str(get("proto", "")), int(get("status", 0)), int(get("size", 0)),
                   str(get("referer")), str(get("ua")), str(get("ja4")), number)
    except (ValueError, KeyError, IndexError, TypeError, OverflowError):
        return None


def clock_problem(hits: list[Hit]) -> str:
    """Spot a log whose timestamps cannot be real.

    Shared datasets are often rewritten to hide who did what and when. Rhythm
    measured on such a log is the rhythm of the rewriting script.
    """
    if len(hits) < 500 or hits[-1].ts - hits[0].ts < 6 * 3600:
        return ""
    minutes = {int(h.ts // 60) % 60 for h in hits}
    if len(minutes) <= 5:
        shown = ", ".join(f":{m:02d}" for m in sorted(minutes))
        return (f"every request falls on minute {shown} of its hour, over "
                f"{(hits[-1].ts - hits[0].ts) / 3600:.0f} hours")
    return ""


def read(lines: Iterable[str], trusted: list | None = None) -> Log:
    log = Log()
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        log.lines += 1
        hit = parse_line(line, number, trusted)
        if hit is None:
            log.unreadable.append(number)
        else:
            log.hits.append(hit)
    # Servers write a line when the answer ends, not when the request arrives.
    log.hits.sort(key=lambda h: h.ts)
    if any(h.ts != int(h.ts) for h in log.hits):
        log.resolution = 0.001
    log.clock_problem = clock_problem(log.hits)
    return log


def open_log(path: str | Path) -> Iterator[str]:
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        yield from handle
