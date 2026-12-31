import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from botradar import cli, page, report
from botradar.engine import BOT, DECLARED, NOTHING, analyse
from botradar.parse import open_log, read

from .helpers import PERSON, hit, log

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / "samples" / "lab.jsonl"
EVIL = '"><script>alert(1)</script>\x1b[2J\u202e'


@pytest.fixture
def hostile():
    pages = [hit(n * 5, f"/{EVIL}{n}", EVIL[:20], EVIL, status=404) for n in range(12)]
    pages += [hit(n * 5, f"/.env?{EVIL}{n}", "203.0.113.1", EVIL, status=404) for n in range(12)]
    return analyse(log(PERSON, pages))


def test_the_report_cannot_be_used_against_its_reader(hostile):
    html = page.render(hostile, EVIL)
    assert "<script" not in html and "&lt;script" in html
    assert "\x1b" not in html and "\u202e" not in html
    assert "default-src 'none'" in html and not re.search(r"https?://", html)


def test_neither_can_the_terminal(hostile):
    text = report.text(hostile, EVIL)
    assert "\x1b" not in text and "\u202e" not in text


def test_json_events(hostile):
    events = [json.loads(line) for line in report.json_lines(hostile)]
    assert len(events) == len(hostile.findings)
    assert {"timestamp", "verdict", "score", "srcip", "signals"} <= events[0].keys()
    assert all("\n" not in line and line.isascii() for line in report.json_lines(hostile))


def test_unreadable_lines_are_reported():
    result = analyse(read(["nonsense", '{"time": 1, "ip": "192.0.2.1", "path": "/"}']))
    assert "1 unreadable line" in report.text(result, "x")


# -- the lab, recorded once from eight robots -------------------------------

def lab(name="lab.jsonl"):
    return analyse(read(open_log(ROOT / "samples" / name)), traps=("/warehouse",))


@pytest.mark.parametrize("name", ["lab.jsonl", "lab-combined.log"])
def test_lab(name):
    verdicts = {}
    for f in lab(name).findings:
        verdicts.setdefault(f.session.ip, set()).add(f.verdict)
    assert verdicts.pop("127.0.0.11") == {DECLARED}
    # A real browser that takes its time gets through. This is a limit of the
    # method, written as a test so that nobody forgets it.
    assert verdicts.pop("127.0.0.1") == {NOTHING}
    if name == "lab.jsonl":
        assert set.union(*verdicts.values()) == {BOT}
    else:                                  # no JA4 and a clock in seconds: less certain, same visitors
        assert NOTHING not in set.union(*verdicts.values())
        assert sum(v == {BOT} for v in verdicts.values()) == 11


def test_the_lab_can_only_visit_this_machine():
    source = (ROOT / "lab" / "robots.py").read_text(encoding="utf-8")
    assert 'HOST, PORT = "127.0.0.1", 8443' in source
    assert set(re.findall(r"https://([\w.]+)", source)) <= {"localhost", "example.org"}


# -- the command ------------------------------------------------------------

def test_command_writes_its_files(tmp_path, capsys):
    html, events = tmp_path / "r.html", tmp_path / "r.jsonl"
    assert cli.main([str(LAB), "--html", str(html), "--json", str(events)]) == 0
    assert "6 robots in disguise" in capsys.readouterr().out
    assert "6 robots in disguise" in html.read_text(encoding="utf-8")
    assert len(events.read_text().splitlines()) == 21


def test_command_reads_standard_input(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(LAB.read_text()))
    assert cli.main(["-"]) == 0
    assert "standard input" in capsys.readouterr().out


@pytest.mark.parametrize("arguments", [["missing.log"], [str(ROOT / "README.md")],
                                       [str(LAB), "--trusted-proxy", "10.0.0"]])
def test_command_explains_its_errors(arguments, capsys):
    assert cli.main(arguments) == 2
    assert capsys.readouterr().err.startswith("botradar: ")


def test_the_report_is_written_even_when_the_output_is_cut(tmp_path):
    html = tmp_path / "r.html"
    process = subprocess.Popen([sys.executable, "-m", "botradar", str(LAB), "--html", str(html)],
                               cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.stdout.close()
    assert process.stderr.read() == b"" and process.wait() == 0
    assert html.exists()
