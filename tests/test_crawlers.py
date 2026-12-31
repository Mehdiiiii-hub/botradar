import json
import socket

import pytest

from botradar import crawlers
from botradar.engine import BOT, DECLARED

from .helpers import hit, judge

GOOGLE = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
BING = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"


@pytest.fixture
def ranges(tmp_path):
    path = tmp_path / "googlebot.json"
    path.write_text(json.dumps({"creationTime": "x", "prefixes": [
        {"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "2001:4860:4801:10::/64"}]}))
    return crawlers.load_ranges(path)


@pytest.mark.parametrize("ip, answer", [
    ("66.249.64.5", "verified"), ("2001:4860:4801:10::1", "verified"), ("203.0.113.1", "impostor"),
    ("not an address", "")])
def test_published_ranges(ranges, ip, answer):
    assert crawlers.check(ip, GOOGLE, ranges) == answer


def test_ranges_of_google_say_nothing_about_bing(ranges):
    assert crawlers.check("203.0.113.1", BING, ranges) == ""


def test_nothing_is_said_without_a_way_to_check():
    assert crawlers.check("203.0.113.1", GOOGLE) == ""


def dns(name, addresses):
    return {"dns": True, "reverse": lambda ip: name, "forward": lambda n: frozenset(addresses)}


def test_dns_confirmed_both_ways():
    ip = "66.249.66.1"
    assert crawlers.check(ip, GOOGLE, **dns("crawl-66-249-66-1.googlebot.com.", [ip])) == "verified"


def test_a_reverse_name_can_be_a_lie():
    # Whoever owns an address chooses its reverse name. Only the forward lookup is Google's.
    assert crawlers.check("203.0.113.1", GOOGLE, **dns("crawl-1.googlebot.com", ["66.249.66.1"])) == "impostor"


def test_a_name_that_only_looks_like_google():
    assert crawlers.check("203.0.113.1", GOOGLE, **dns("evil-googlebot.com", ["203.0.113.1"])) == "impostor"


def test_a_broken_resolver_accuses_nobody():
    def fails(_):
        raise socket.gaierror("no network")
    assert crawlers.check("66.249.66.1", GOOGLE, dns=True, reverse=fails) == ""


def test_no_reverse_name_at_all():
    def unknown(_):
        raise socket.herror(1, "Unknown host")
    assert crawlers.check("203.0.113.1", GOOGLE, dns=True, reverse=unknown) == "impostor"


def test_an_impostor_is_a_robot_and_the_real_one_is_declared(ranges):
    found = judge([hit(0, "/", "66.249.64.5", GOOGLE), hit(0, "/", "203.0.113.1", GOOGLE)], ranges=ranges)
    assert found["66.249.64.5"][0].verdict == DECLARED
    assert found["203.0.113.1"][0].verdict == BOT
