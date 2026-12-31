"""Eight robots that visit the lab shop, each with its own habits.

    python lab/robots.py          while lab/site.py is running

They can only visit this machine: the address is a constant, on purpose. Each
one uses its own loopback address, so that the log shows who did what.
"""

from __future__ import annotations

import http.client
import random
import ssl
import sys
import threading
import time

HOST, PORT = "127.0.0.1", 8443
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/{}.0.0.0 Safari/537.36")
FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{0}.0) Gecko/20100101 Firefox/{0}.0"


class Client:
    def __init__(self, address: str, agent: str):
        context = ssl.create_default_context()
        context.check_hostname = False        # the lab certificate is signed by nobody
        context.verify_mode = ssl.CERT_NONE
        self.agent = agent
        self.connection = http.client.HTTPSConnection(
            HOST, PORT, timeout=20, context=context, source_address=(address, 0))

    def get(self, path: str, method: str = "GET", body: str | None = None) -> int:
        self.connection.request(method, path, body, {"User-Agent": self.agent})
        response = self.connection.getresponse()
        response.read()
        return response.status


def signed() -> None:
    """Says what it is, reads the rules, takes its time."""
    client = Client("127.0.0.11", "lab-crawler/1.0 (+https://example.org/bot) Python-urllib/3")
    for path in ("/robots.txt", "/", "/category/1", "/category/2", "/category/3", "/item/1", "/item/2"):
        client.get(path)
        time.sleep(2)


def metronome() -> None:
    """Says it is Chrome and asks for one item every 1.5 seconds, in order."""
    client = Client("127.0.0.12", CHROME.format(150))
    for n in range(1, 41):
        client.get(f"/item/{n}")
        time.sleep(1.5)


def random_waits() -> None:
    """Says it is Firefox, shuffles its list and waits 1 to 3 seconds."""
    client, dice = Client("127.0.0.13", FIREFOX.format(148)), random.Random(7)
    items = list(range(1, 41))
    dice.shuffle(items)
    for n in items:
        client.get(f"/item/{n}")
        time.sleep(dice.uniform(1, 3))


def scanner() -> None:
    """Looks for files that a careless administrator leaves behind."""
    client = Client("127.0.0.14", "Mozilla/5.0")
    for path in ("/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/backup.sql", "/admin.bak",
                 "/server-status", "/cgi-bin/test", "/.aws/credentials", "/setup.php"):
        client.get(path)
        time.sleep(0.2)


def guesser() -> None:
    """Tries passwords."""
    client = Client("127.0.0.15", CHROME.format(149))
    client.get("/login")
    for n in range(40):
        client.get("/login", "POST", f"user=admin&password=guess{n}")
        time.sleep(1)


def swarm() -> None:
    """Eight addresses that share sixty items. Each one alone looks harmless."""
    dice = random.Random(3)
    items = list(range(1, 57))
    dice.shuffle(items)

    def member(number: int) -> None:
        client, own = Client(f"127.0.0.{20 + number}", CHROME.format(151)), random.Random(number)
        for n in items[number * 7: number * 7 + 7]:
            client.get(f"/item/{n}")
            time.sleep(own.lognormvariate(1.2, 0.9))

    team = [threading.Thread(target=member, args=(n,)) for n in range(8)]
    for thread in team:
        thread.start()
    for thread in team:
        thread.join()


def shapeshifter() -> None:
    """One address that changes browser every two pages."""
    agents = [CHROME.format(v) for v in (140, 143, 146, 152)] + [FIREFOX.format(v) for v in (139, 142, 145)]
    for number, agent in enumerate(agents):
        client = Client("127.0.0.16", agent)
        for n in (number * 2 + 1, number * 2 + 2):
            client.get(f"/item/{n}")
            time.sleep(random.lognormvariate(0.8, 0.8))


def patient() -> None:
    """A real browser, driven by a script, that clicks links and takes its time.

    Expected to get through: a log alone does not hold what would give it away.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("patient: skipped (pip install playwright, then: playwright install chrome)")
        return
    dice = random.Random(11)
    with sync_playwright() as play:
        browser = play.chromium.launch(channel="chrome", args=["--no-proxy-server"])
        version = browser.version.split(".")[0]
        tab = browser.new_context(ignore_https_errors=True, user_agent=CHROME.format(version)).new_page()
        tab.goto(f"https://localhost:{PORT}/")
        for _ in range(15):
            tab.wait_for_timeout(1000 * min(40, dice.lognormvariate(1.5, 1.1)))
            links = tab.locator("a:not(.hp)")
            links.nth(dice.randrange(links.count())).click()
        browser.close()


ROBOTS = (signed, metronome, random_waits, scanner, guesser, swarm, shapeshifter, patient)


def main() -> None:
    chosen = [r for r in ROBOTS if not sys.argv[1:] or r.__name__ in sys.argv[1:]]
    if not chosen:
        sys.exit(f"choose among: {', '.join(r.__name__ for r in ROBOTS)}")

    def run(robot) -> None:
        try:
            robot()
            print(f"{robot.__name__}: done")
        except ConnectionRefusedError:
            print(f"{robot.__name__}: nobody answers, is lab/site.py running?")

    threads = [threading.Thread(target=run, args=(r,)) for r in chosen]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


if __name__ == "__main__":
    main()
