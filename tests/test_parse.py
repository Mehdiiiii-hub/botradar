import gzip
import ipaddress
import json

import pytest

from botradar.parse import Hit, clean, clock_problem, open_log, parse_line, read, real_client

LINE = ('203.0.113.9 - - [17/May/2015:10:05:03 +0200] "GET /a?b=1 HTTP/1.1" 200 512 '
        '"https://site.example/" "Mozilla/5.0 (X11; Linux x86_64) Firefox/27.0"')


def test_combined_line():
    h = parse_line(LINE, 7)
    assert (h.ip, h.method, h.path, h.proto, h.status, h.size, h.line) == (
        "203.0.113.9", "GET", "/a?b=1", "HTTP/1.1", 200, 512, 7)
    assert h.referer == "https://site.example/" and h.ua.endswith("Firefox/27.0")
    assert h.ts == 1431849903.0            # 08:05:03 UTC: the time zone is applied


def test_common_format_has_no_referer_or_agent():
    h = parse_line('::1 - bob [17/May/2015:10:05:03 +0000] "GET / HTTP/1.0" 304 -')
    assert (h.ip, h.size, h.referer, h.ua) == ("::1", 0, "", "")


def test_quotes_inside_the_user_agent():
    h = parse_line(LINE.replace("Mozilla/5.0", 'evil \\" agent'))
    assert h.ua.startswith('evil \\" agent')


def test_dash_means_empty():
    h = parse_line(LINE.replace("https://site.example/", "-"))
    assert h.referer == ""


def test_tls_bytes_on_a_plain_port_are_still_a_visit():
    h = parse_line(LINE.replace("GET /a?b=1 HTTP/1.1", "\\x16\\x03\\x01\\x02"))
    assert h.method == "" and h.path.startswith("\\x16")


@pytest.mark.parametrize("line", [
    "", "hello", "{", "[]", '{"time": 1}', '{"time": "x", "ip": "1.1.1.1"}',
    LINE.replace("May", "Mai"), LINE.replace("17/", "99/"),
    '{"time": 1, "ip": "1.1.1.1", "status": "abc"}', '{"time": 1e400, "ip": ""}'])
def test_lines_that_are_not_requests(line):
    assert parse_line(line) is None


@pytest.mark.parametrize("entry", [
    {"time": 1431849903, "ip": "203.0.113.9", "method": "get", "path": "/a", "ua": "x", "ja4": "t"},
    {"time_iso8601": "2015-05-17T10:05:03+02:00", "remote_addr": "203.0.113.9", "request_method": "GET",
     "request_uri": "/a", "http_user_agent": "x", "http_ssl_ja4": "t"},
    {"@timestamp": "2015-05-17T08:05:03Z", "client_ip": "203.0.113.9", "method": "GET", "url": "/a",
     "user_agent": "x", "ssl_ja4": "t"},
    {"time_local": "17/May/2015:10:05:03 +0200", "remote_ip": "203.0.113.9", "method": "GET", "uri": "/a",
     "ua": "x", "ja4": "t"}])
def test_json_with_the_names_of_different_servers(entry):
    h = parse_line(json.dumps(entry))
    assert (h.ts, h.ip, h.method, h.path, h.ua, h.ja4) == (1431849903.0, "203.0.113.9", "GET", "/a", "x", "t")


PROXIES = [ipaddress.ip_network("10.0.0.0/8")]


@pytest.mark.parametrize("ip, forwarded, expected", [
    ("10.0.0.1", "203.0.113.9", "203.0.113.9"),
    ("10.0.0.1", "1.2.3.4, 203.0.113.9", "203.0.113.9"),          # the left part can be invented
    ("10.0.0.1", "203.0.113.9, 10.0.0.2", "203.0.113.9"),         # two of our own proxies
    ("198.51.100.1", "203.0.113.9", "198.51.100.1"),              # not our proxy: not believed
    ("10.0.0.1", "", "10.0.0.1"),
    ("10.0.0.1", "nonsense", "10.0.0.1"),
    ("10.0.0.1", "10.0.0.3", "10.0.0.1")])
def test_forwarded_address(ip, forwarded, expected):
    assert real_client(ip, forwarded, PROXIES) == expected


def test_forwarded_address_is_ignored_by_default():
    assert real_client("10.0.0.1", "203.0.113.9", []) == "10.0.0.1"


def test_read_counts_what_it_cannot_read_and_sorts():
    later = LINE.replace("10:05:03", "10:06:00")
    log = read([later, "garbage", "", LINE])
    assert (log.lines, log.unreadable, len(log.hits)) == (3, [2], 2)
    assert log.hits[0].ts < log.hits[1].ts and log.resolution == 1.0


def test_resolution_is_finer_when_the_log_has_milliseconds():
    assert read(['{"time": 1.5, "ip": "1.1.1.1"}']).resolution < 1


def test_gzip(tmp_path):
    path = tmp_path / "access.log.gz"
    with gzip.open(path, "wt") as handle:
        handle.write(LINE + "\n")
    assert len(read(open_log(path)).hits) == 1


def hits_at(times):
    return [Hit(t, "1.1.1.1", "GET", "/", "", 200, 0, "", "") for t in times]


def test_a_rewritten_clock_is_noticed():
    assert ":05" in clock_problem(hits_at(n // 20 * 3600 + 300 + n % 60 for n in range(1000)))


def test_a_normal_clock_is_not():
    assert clock_problem(hits_at(n * 97 for n in range(1000))) == ""


def test_a_short_busy_log_is_not_a_broken_clock():
    assert clock_problem(hits_at(n / 10 for n in range(1000))) == ""


def test_clean_removes_what_could_fool_a_reader():
    assert "\x1b" not in clean("\x1b[31mred") and "\u202e" not in clean("a\u202eb")
    assert clean("a\nb") == "a\ufffdb" and len(clean("x" * 500, 50)) == 50
