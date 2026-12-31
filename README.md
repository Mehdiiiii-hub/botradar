# 🤖 BotRadar

**Who is really visiting your website? Robot detection from a web server log, with the evidence and the doubt.**

BotRadar reads an Nginx or Apache log, finds the visitors that behave like
machines, and shows why. It looks at rhythm, at what a visitor takes and never
takes, and at the TLS handshake, which says "Python" even when the user agent
says "Chrome". Next to each clue it gives the innocent explanation to rule out.

Third of a series with [AI Log Analyzer](https://github.com/Mehdiiiii-hub/ai-log-analyzer)
(login logs) and [CyberSOC AI](https://github.com/Mehdiiiii-hub/cybersoc-ai)
(alert triage). This one has no AI in it: everything it says can be recomputed by hand.

![Tests](https://img.shields.io/badge/tests-147%20passing-brightgreen)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

![The report: a timer next to an ordinary visit](docs/screenshots/report.png)

## Try it

Nothing to install. A recorded log is included.

```bash
git clone https://github.com/Mehdiiiii-hub/botradar
cd botradar
python -m botradar samples/lab.jsonl --trap /warehouse --html report.html
```

Then on your own log, plain or `.gz`:

```bash
python -m botradar /var/log/nginx/access.log --html report.html --json events.jsonl
```

`--json` writes one event per visit, for a SIEM. `python -m botradar --help` lists the rest.

## What it looks at

| Clue | What gives the robot away | What else it could be |
|---|---|---|
| Rhythm | Pauses that are all alike | A page that refreshes itself |
| Handshake (JA4) | "Chrome" that opens TLS exactly like Python | An antivirus that opens TLS |
| Bare pages | Forty pages and not one image | A text browser, a screen reader |
| Counting | `/item/1`, `/item/2`, `/item/3`... | Someone pressing "next" |
| Many addresses | Eight visitors who never take the same page twice | A popular browser on a huge site |
| Many disguises | One address, a new browser every two pages | A shared address with a cache |
| Probes, logins | `/.env`, `/backup.sql`, forty passwords | Your own scanner, a broken app |
| False Googlebot | An address that Google does not own | Nothing: this one is a proof |

Fifteen rules on single visits, two across visits. Four choices matter more than the rules:

- **One clue never convicts.** It takes two, except for a proven false identity.
- **Being a robot is not being hostile.** The verdict and the intent are separate. Intent uses the
  [OWASP list of automated threats](https://owasp.org/www-project-automated-threats-to-web-applications/)
  and MITRE ATT&CK.
- **It learns what is normal from the log itself.** If the site keeps its images on a CDN, "no images"
  proves nothing, so the rule turns itself off and the report says so.
- **"Nothing found" is never written "human".**

![One robot behind eight addresses](docs/screenshots/swarm.png)

*Eight addresses, each one harmless alone. Together they took 56 pages and repeated none.*

## Does it work?

**On a real log, without looking at the names.** Real logs have no labels, except that honest robots
sign their visits. So the user agent was hidden from the rules, and the signatures were used to mark the
exam, on [10,000 requests of a real blog](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/apache_logs)
published by Elastic:

| Signed robots | Found by behaviour alone |
|---|---|
| Visits of 5 pages or more | **50 of 63 (79%)** |
| All visits, most of them one page long | 50 of 633 (8%) |

Both lines are true. A visit of one page does not contain enough to judge, and BotRadar answers "too
short" instead of guessing. The same run flagged 19 visits that claimed to be browsers, among them an
"Internet Explorer 9" that reads `robots.txt`. How they were checked, what was missed and why:
[docs/EVALUATION.md](docs/EVALUATION.md).

That log also had a trap: every timestamp falls on minute :05 of its hour. The dataset was rewritten
before publication, so any rhythm measured on it is fiction. BotRadar notices and switches off
everything based on time.

**In the lab,** against eight robots written for the occasion. This is a demonstration, not a
measurement: the same person wrote the robots and the rules.

| Robot | Plain Nginx log | With JA4 and milliseconds |
|---|---|---|
| Fixed timer, says it is Chrome | robot | robot |
| Waits 1 to 3 seconds, shuffled order | robot | robot |
| Vulnerability scanner | robot | robot |
| Eight addresses sharing the work | robot | robot |
| Password guessing | suspect | robot |
| Changes browser every two pages | suspect | robot |
| Honest crawler | declared | declared |
| Real Chrome driven by a script, patient | **nothing found** | **nothing found** |

The last line is the limit of the method. A patient robot in a real browser leaves an ordinary log.
It is [written as a test](tests/test_output.py), so that nobody forgets it.

## The lab

A small HTTPS shop that computes the JA4 of its visitors, and eight robots that can only visit your own machine.

```bash
python lab/site.py        # then visit https://localhost:8443 yourself, for two minutes
python lab/robots.py      # in a second terminal
python -m botradar lab/access.jsonl --trap /warehouse --html report.html
```

## Getting more out of your log

The usual format writes seconds and no fingerprint. This one gives milliseconds, and the visitor's
address when a proxy stands in front (add `--trusted-proxy 10.0.0.0/8` with the range of *your* proxy;
otherwise the header is ignored, because anyone can type it):

```nginx
log_format botradar escape=json
  '{"time":$msec,"ip":"$remote_addr","xff":"$http_x_forwarded_for",'
  '"method":"$request_method","path":"$request_uri","proto":"$server_protocol",'
  '"status":$status,"size":$body_bytes_sent,'
  '"referer":"$http_referer","ua":"$http_user_agent"}';
```

For JA4, Nginx needs [FoxIO's module](https://github.com/FoxIO-LLC/ja4-nginx-module), then add
`"ja4":"$http_ssl_ja4"`. To unmask false Googlebots, download `googlebot.json` from
[Google's page](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)
and pass it with `--crawler-ranges`.

## A log is hostile input

Every path and user agent in a log was written by a stranger. The report escapes all of it, contains no
script and forbids scripts by policy, and the terminal output removes control characters. The tests try
to break both. A real log also holds the addresses of real people: `.gitignore` keeps logs and reports
out of the repository.

## Limits

- It explains a log after the fact. It blocks nobody, and should not be wired to something that does.
- Shared addresses, screen readers and company proxies look unusual without being robots.
- A tool that copies the handshake of a real browser defeats the JA4 clue. The other clues remain.
- The weights were set by hand and reasoned about, not learned from labelled data.

## Tests

```bash
pip install pytest
python -m pytest
```

147 tests, including the published JA4 test vectors, half a dozen innocent visitors who must be left
alone, and hostile log lines. 500,000 lines take about 6 seconds and nothing leaves your machine
(except with `--dns`).

## Credits

JA4 is by [FoxIO](https://github.com/FoxIO-LLC/ja4), BSD 3-Clause; this is an independent
implementation of the public specification. Sample blog log: Elastic, Apache 2.0, not redistributed here.
Code: MIT.
