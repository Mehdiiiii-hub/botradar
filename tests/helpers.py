"""Build small logs by hand, so that each test shows the habit it is about."""

from botradar.engine import analyse
from botradar.parse import Hit, Log

CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/150.0.0.0 Safari/537.36")
FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0"
CHROME_JA4 = "t13d1517h2_8daaf6152771_344585cda68d"
PYTHON_JA4 = "t13d1712h1_ab0a1bf427ad_882d495ac381"
START = 1_800_000_000.0


def hit(at, path, ip="198.51.100.7", ua=CHROME, method="GET", status=200, referer="", ja4="",
        proto="HTTP/1.1"):
    return Hit(START + at, ip, method, path, proto, status, 100, referer, ua, ja4)


def reader(times, ip="192.0.2.10", ua=CHROME, ja4="", paths=None):
    """Somebody with a real browser: each page brings its style and image."""
    hits, before = [], ""
    for n, at in enumerate(times):
        path = paths[n] if paths else f"/post-{chr(97 + n % 26)}"
        own = f"https://site.example{path}"
        hits += [hit(at, path, ip, ua, referer=before, ja4=ja4),
                 hit(at + 0.05, "/static/site.css", ip, ua, referer=own, ja4=ja4),
                 hit(at + 0.06, f"/static{path}.png", ip, ua, referer=own, ja4=ja4)]
        before = own
    return hits


# A visit nobody should ever flag. It also teaches the site's habits.
PERSON = reader([0, 4, 31, 38, 120, 126, 300, 303, 340, 500, 512, 700])


def log(*groups, resolution=0.001):
    hits = sorted((h for group in groups for h in group), key=lambda h: h.ts)
    return Log(hits, len(hits), [], resolution)


def judge(*groups, resolution=0.001, **options):
    """Analyse next to one real reader, and give back the findings by address."""
    result = analyse(log(PERSON, *groups, resolution=resolution), **options)
    found = {}
    for f in result.findings:
        found.setdefault(f.session.ip, []).append(f)
    return found


def ids(finding):
    return {s.id for s in finding.signals}
