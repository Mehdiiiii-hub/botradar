import pytest

from botradar.agents import identify
from botradar.sessions import kind_of

from .helpers import CHROME, FIREFOX

SAFARI_IOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "


@pytest.mark.parametrize("ua, kind, name", [
    ("", "none", "no user agent"),
    ("curl/8.5.0", "tool", "curl"),
    ("python-requests/2.34.2", "tool", "python-requests"),
    ("Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/159.0.0.0 Safari/537.36", "tool", "HeadlessChrome"),
    ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "crawler", "Googlebot"),
    ("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "crawler", "bingbot"),
    ("UniversalFeedParser/4.2 +http://feedparser.org/", "crawler", "UniversalFeedParser"),
    (CHROME, "browser", "Chrome"),
    (CHROME + " Edg/150.0.0.0", "browser", "Edge"),
    (CHROME + " OPR/120.0.0.0", "browser", "Opera"),
    (FIREFOX, "browser", "Firefox"),
    ("Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko", "browser", "Internet Explorer"),
    ("Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)", "browser", "Internet Explorer"),
    ("Mozilla/5.0", "other", "Mozilla")])
def test_identify(ua, kind, name):
    agent = identify(ua)
    assert (agent.kind, agent.name) == (kind, name)


def test_the_owner_of_a_cubot_phone_is_a_person():
    ua = "Mozilla/5.0 (Linux; Android 12; CUBOT X50) AppleWebKit/537.36 Chrome/150.0.0.0 Mobile Safari/537.36"
    assert identify(ua).kind == "browser"


@pytest.mark.parametrize("ua", [
    SAFARI_IOS + "Version/18.0 Mobile/15E148 Safari/604.1",
    SAFARI_IOS + "CriOS/150.0.0.0 Mobile/15E148 Safari/604.1",
    SAFARI_IOS + "FxiOS/148.0 Mobile/15E148 Safari/605.1.15"])
def test_every_browser_of_an_iphone_is_safari_inside(ua):
    assert identify(ua).engine == "webkit"


def test_modern_means_http2_and_tls13():
    assert identify(CHROME).modern
    assert not identify(CHROME.replace("150", "49")).modern


@pytest.mark.parametrize("path, kind", [
    ("/", "page"), ("/a.html?x=.css", "page"), ("/a.css?v=3", "asset"), ("/LOGO.PNG", "asset"),
    ("/robots.txt", "robots"), ("/api/cart", "call"), ("/fr/api/cart", "call"), ("/data.json", "call"),
    ("/apiculture", "page"), ("/product/api-guide", "page")])
def test_kind_of(path, kind):
    assert kind_of(path) == kind
