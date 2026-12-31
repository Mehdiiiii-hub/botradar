import random

import pytest

from botradar.engine import BOT, DECLARED, NOTHING, SHORT, SUSPECT, analyse

from .helpers import (CHROME, CHROME_JA4, FIREFOX, PERSON, PYTHON_JA4, hit, ids, judge, log, reader)

IP = "198.51.100.7"


def test_a_person_is_left_alone():
    finding = judge()["192.0.2.10"][0]
    assert finding.verdict == NOTHING and finding.signals == []


# -- rhythm -----------------------------------------------------------------

def test_a_fixed_timer():
    finding = judge(reader([n * 5 for n in range(20)], IP))[IP][0]
    assert ids(finding) == {"METRONOME"} and finding.verdict == SUSPECT


def test_one_coffee_break_does_not_hide_a_timer():
    times = [n * 5 + (900 if n > 9 else 0) for n in range(20)]
    assert "METRONOME" in ids(judge(reader(times, IP))[IP][0])


def share_flagged(wait, visits=300, pauses=25):
    flagged = 0
    for seed in range(visits):
        dice, now, times = random.Random(seed), 0.0, []
        for _ in range(pauses + 1):
            times.append(now)
            now += wait(dice)
        flagged += bool(ids(judge(reader(times, IP))[IP][0]) & {"METRONOME", "NARROW_WAITS"})
    return flagged / visits


def test_random_waits_in_a_narrow_range():
    assert share_flagged(lambda dice: dice.uniform(1, 3)) >= 0.85


def test_waits_of_very_different_lengths_are_not_a_timer():
    assert share_flagged(lambda dice: dice.lognormvariate(2, 1)) <= 0.03


def test_a_clock_in_seconds_is_too_coarse_for_fast_visits():
    times = [float(int(n * 1.4)) for n in range(20)]
    assert "METRONOME" not in ids(judge(reader(times, IP), resolution=1.0)[IP][0])


def test_too_few_pages_say_nothing_about_rhythm():
    assert ids(judge(reader([0, 5, 10, 15, 20], IP))[IP][0]) == set()


def test_speed():
    assert "SPEED" in ids(judge(reader([n * 0.5 for n in range(9)], IP))[IP][0])
    assert "SPEED" not in ids(judge(reader([n * 2 for n in range(9)], IP))[IP][0])


def test_an_app_that_calls_its_api_is_not_a_fast_reader():
    calls = [hit(n * 0.2, f"/api/items?page={n}", IP) for n in range(100)]
    finding = judge(reader([0, 9, 40], IP), calls)[IP][0]
    assert finding.signals == [] and finding.verdict == SHORT


def test_a_pdf_read_in_pieces_is_one_click():
    pieces = [hit(50 + n * 0.1, "/slides.pdf", IP, status=206) for n in range(40)]
    assert judge(reader([0, 9, 40], IP), pieces)[IP][0].signals == []


def test_marathon():
    dice = random.Random(2)
    times = sorted(dice.uniform(0, 9 * 3600) for _ in range(400))
    assert "MARATHON" in ids(judge(reader(times, IP))[IP][0])


def test_time_is_ignored_when_the_clock_is_wrong():
    many = [h for hour in range(30) for h in reader([hour * 3600 + 5 * n for n in range(12)], IP)]
    result = analyse(log(many))
    assert result.log.clock_problem == ""              # set by read(), so set it by hand here
    broken = log(many)
    broken.clock_problem = "rewritten"
    assert all(not ids(f) & {"METRONOME", "SPEED", "MARATHON"} for f in analyse(broken).findings)


# -- what it takes ----------------------------------------------------------

def bare(count=8, ip=IP, ua=CHROME, step=60, **more):
    dice = random.Random(count)
    return [hit(n * step + dice.uniform(0, step), f"/p-{chr(97 + n)}", ip, ua, **more) for n in range(count)]


def test_pages_without_images_or_referer():
    assert ids(judge(bare())[IP][0]) == {"BARE_PAGES", "NO_REFERER"}


def test_not_when_the_images_are_on_a_cdn():
    pages = [h for h in PERSON if not h.path.startswith("/static")]
    result = analyse(log(pages, bare()))
    assert not any("BARE_PAGES" in ids(f) for f in result.findings)
    assert any("images" in what for what, _ in result.site.skipped)


def test_counting():
    pages = [hit(n * 40 + n % 3 * 9, f"/item/{n}", IP) for n in range(1, 12)]
    assert "COUNTING" in ids(judge(pages)[IP][0])


def test_counting_down_and_by_tens():
    pages = [hit(n * 40, f"/list?start={200 - 10 * n}&lang=en1", IP) for n in range(12)]
    # The last number of the address is the constant "1": nothing counts there.
    assert "COUNTING" not in ids(judge(pages)[IP][0])
    pages = [hit(n * 40, f"/list?lang=en1&start={200 - 10 * n}", IP) for n in range(12)]
    assert "COUNTING" in ids(judge(pages)[IP][0])


def test_taking_everything_in_a_shuffled_order():
    numbers = list(range(1, 31))
    random.Random(5).shuffle(numbers)
    pages = [hit(i * 40, f"/item/{n}", IP) for i, n in enumerate(numbers)]
    assert "COVERAGE" in ids(judge(pages)[IP][0])


def test_reloading_the_same_page_is_not_counting():
    assert "COUNTING" not in ids(judge([hit(n * 40, "/item/5", IP) for n in range(20)])[IP][0])


def test_robots_txt_head_and_closed_pages():
    pages = [hit(0, "/robots.txt", IP), *(hit(n * 50, f"/x{chr(97 + n)}", IP, method="HEAD") for n in range(1, 4)),
             hit(300, "/private/a", IP), hit(400, "/private/b", IP)]
    found = ids(judge(pages, robots_txt="User-agent: *\nDisallow: /private/")[IP][0])
    assert {"ROBOTS_TXT", "HEAD", "CLOSED_PAGES"} <= found


def test_trap():
    finding = judge([hit(0, "/trap?x=1", IP)], traps=("/trap",))[IP][0]
    assert ids(finding) == {"TRAP"} and finding.verdict == SUSPECT      # one clue never convicts


# -- how it speaks ----------------------------------------------------------

def test_a_browser_with_the_handshake_of_a_declared_tool():
    tool = [hit(0, "/", "203.0.113.5", "python-requests/2.34", ja4=PYTHON_JA4)]
    finding = judge(tool, bare(ja4=PYTHON_JA4))[IP][0]
    assert "TLS_OF_A_TOOL" in ids(finding) and finding.verdict == BOT


def test_a_browser_that_never_offers_http2():
    assert "TLS_SHAPE" in ids(judge(bare(ja4=PYTHON_JA4))[IP][0])


def test_an_old_browser_is_allowed_to_be_old():
    assert "TLS_SHAPE" not in ids(judge(bare(ua=CHROME.replace("150", "49"), ja4=PYTHON_JA4))[IP][0])


def test_a_websocket_does_not_betray_a_real_browser():
    # Chrome offers HTTP/1.1 only for a WebSocket, so it shows two fingerprints.
    socket = [hit(2, "/live", IP, ja4="t13d1516h1_8daaf6152771_000000000001")]
    assert "TLS_SHAPE" not in ids(judge(reader([0, 9, 50, 70], IP, ja4=CHROME_JA4), socket)[IP][0])


def test_two_engines_cannot_share_a_handshake():
    found = judge(reader([0, 9, 50], IP, ja4=CHROME_JA4),
                  reader([0, 20, 90], "198.51.100.8", FIREFOX, ja4=CHROME_JA4))
    assert "TLS_SHARED" in ids(found["198.51.100.8"][0])


def test_old_protocol_only_counts_where_browsers_speak_http2():
    def speaking(proto, hits):
        for h in hits:
            h.proto = proto
        return hits
    modern = speaking("HTTP/2.0", reader([0, 9, 50, 80, 200], "192.0.2.77"))
    result = analyse(log(modern, bare(proto="HTTP/1.1")))
    assert any("OLD_PROTOCOL" in ids(f) for f in result.findings)
    assert "OLD_PROTOCOL" not in ids(judge(bare())[IP][0])


# -- what it is after -------------------------------------------------------

def test_vulnerability_scan():
    pages = [hit(n * 30, p, IP, status=404) for n, p in enumerate(
        ("/.env", "/wp-login.php", "/%2e%2e/%2e%2e/etc/passwd", "/x?q=${jndi:ldap://a}"))]
    finding = judge(pages)[IP][0]
    assert "PROBES" in ids(finding) and "T1595.002" in finding.intent


def test_a_site_that_really_uses_wordpress():
    pages = [hit(n * 30, p, IP) for n, p in enumerate(
        ("/wp-login.php", "/wp-admin/", "/wp-admin/post.php", "/wp-admin/edit.php"))]
    assert "PROBES" not in ids(judge(pages)[IP][0])


def test_password_guessing():
    tries = [hit(n * 7 + n % 5, "/login", IP, method="POST", status=401) for n in range(25)]
    finding = judge(tries)[IP][0]
    assert "LOGINS" in ids(finding) and "T1110" in finding.intent


def test_a_forgotten_password_is_not_an_attack():
    tries = [hit(n * 25, "/login", IP, method="POST", status=401) for n in range(6)]
    assert "LOGINS" not in ids(judge(tries)[IP][0])


# -- who it says it is ------------------------------------------------------

def test_declared_robots_are_not_called_disguised():
    finding = judge(bare(ua="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"))[IP][0]
    assert finding.verdict == DECLARED


def test_no_user_agent():
    assert "NO_AGENT" in ids(judge(bare(ua=""))[IP][0])


@pytest.mark.parametrize("count, verdict", [(1, SHORT), (4, SHORT)])
def test_too_short_to_judge(count, verdict):
    assert judge(bare(count))[IP][0].verdict == verdict


# -- across visits ----------------------------------------------------------

def browsers(count):
    return [CHROME.replace("150", str(120 + n)) for n in range(count)]


def test_one_address_with_many_disguises():
    visits = [h for n, ua in enumerate(browsers(6)) for h in bare(2, ua=ua, step=20 + n)]
    assert all("MANY_AGENTS" in ids(f) for f in judge(visits)[IP])


def test_a_school_behind_one_address():
    visits = [h for n, ua in enumerate(browsers(12)) for h in reader([n * 3, n * 3 + 40, n * 3 + 95], IP, ua)]
    assert all(f.signals == [] for f in judge(visits)[IP])


def swarm(size=8, share=5, overlap=False):
    return [h for member in range(size) for h in (
        hit(n * 50 + member * 7 + n * member, f"/item/x{n if overlap else member * share + n}y",
            f"203.0.113.{member}") for n in range(share))]


def test_many_addresses_that_share_the_work():
    result = analyse(log(PERSON, swarm()))
    team = [v for v in result.visitors if len(v.addresses) == 8]
    assert len(team) == 1 and team[0].first.verdict == BOT and result.count(BOT) == 1


def test_strangers_read_the_same_popular_pages():
    found = judge(swarm(overlap=True))
    assert all("MANY_ADDRESSES" not in ids(f) for group in found.values() for f in group)
