"""A small HTTPS shop to visit, which logs the JA4 of every client.

    python lab/site.py            then open https://localhost:8443

It listens on this machine only. The certificate is made on the first run and
signed by nobody, so the browser will ask before opening the page: that is
expected here, and never a good habit elsewhere.
"""

from __future__ import annotations

import argparse
import html
import json
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from botradar.ja4 import from_client_hello, record_length  # noqa: E402

ITEMS = 60
TRAP = "/warehouse"
ROBOTS = f"User-agent: *\nDisallow: {TRAP}\nDisallow: /account\n"
STYLE = """body{font:17px/1.6 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}
nav a{margin-right:1rem} img{display:block;margin:1rem 0}
.hp{position:absolute;left:-9999px}"""


def page(title: str, body: str) -> str:
    return (f"<!doctype html><html lang=en><meta charset=utf-8><title>{html.escape(title)}</title>"
            "<link rel=stylesheet href=/static/shop.css><script src=/static/shop.js defer></script>"
            "<nav><a href=/>Home</a><a href=/category/1>Lamps</a><a href=/category/2>Chairs</a>"
            f"<a href=/category/3>Tables</a><a href=/login>Log in</a></nav>"
            # Nobody sees this link. A robot that follows every href does.
            f"<a class=hp href={TRAP} tabindex=-1 aria-hidden=true>stock</a>"
            f"<h1>{html.escape(title)}</h1>{body}</html>")


def answer(method: str, path: str) -> tuple[int, str, bytes]:
    bare = path.split("?", 1)[0]
    parts = bare.strip("/").split("/")
    if bare == "/robots.txt":
        return 200, "text/plain", ROBOTS.encode()
    if bare == "/static/shop.css":
        return 200, "text/css", STYLE.encode()
    if bare == "/static/shop.js":
        return 200, "text/javascript", b"document.documentElement.dataset.ready = 1"
    if parts[0] == "static" and bare.endswith(".svg"):
        hue = sum(bare.encode()) * 47 % 360
        return 200, "image/svg+xml", (f"<svg xmlns='http://www.w3.org/2000/svg' width='320' height='180'>"
                                      f"<rect width='320' height='180' fill='hsl({hue} 45% 60%)'/></svg>").encode()
    if bare == "/":
        links = "".join(f"<li><a href=/item/{n}>Item {n}</a>" for n in range(1, 13))
        return 200, "text/html", page("A shop that sells nothing", f"<ul>{links}</ul>").encode()
    if parts[0] == "category" and len(parts) == 2 and parts[1] in "123":
        start = (int(parts[1]) - 1) * 20 + 1
        links = "".join(f"<li><a href=/item/{n}>Item {n}</a>" for n in range(start, start + 20))
        return 200, "text/html", page(f"Category {parts[1]}", f"<ul>{links}</ul>").encode()
    if parts[0] == "item" and len(parts) == 2 and parts[1].isdecimal() and 1 <= int(parts[1]) <= ITEMS:
        n = int(parts[1])
        near = "".join(f"<a href=/item/{m}>Item {m}</a> " for m in (n - 1, n + 1, n % 7 + 40) if 1 <= m <= ITEMS)
        return 200, "text/html", page(f"Item {n}", f"<img src=/static/item-{n}.svg alt=''><p>{n * 7} euros."
                                      f"<p>See also: {near}").encode()
    if bare == TRAP:
        return 200, "text/html", page("Nothing here", "<p>How did you find this page?").encode()
    if bare == "/login":
        if method == "POST":
            return 401, "text/html", page("Log in", "<p>Wrong password.").encode()
        return 200, "text/html", page("Log in", "<form method=post><input name=user><input name=password "
                                      "type=password><button>Log in</button></form>").encode()
    return 404, "text/html", page("Not found", "").encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    ja4 = ""

    def _serve(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(min(length, 65536))
        status, kind, body = answer(self.command, self.path)
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.server.write_log({
            "time": round(time.time(), 3), "ip": self.client_address[0], "method": self.command,
            "path": self.path, "proto": self.request_version, "status": status, "size": len(body),
            "referer": self.headers.get("Referer", ""), "ua": self.headers.get("User-Agent", ""),
            "ja4": self.ja4})

    do_GET = do_POST = do_HEAD = _serve

    def log_message(self, *_: object) -> None:
        pass


class Shop(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, port: int, log_path: Path, certificate: tuple[Path, Path]):
        super().__init__(("127.0.0.1", port), Handler, bind_and_activate=False)
        self.allow_reuse_address = True
        self.server_bind()
        self.server_activate()
        self.log_file = log_path.open("a", encoding="utf-8", buffering=1)
        self.lock = threading.Lock()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(*certificate)
        self.context.set_alpn_protocols(["http/1.1"])

    def write_log(self, entry: dict) -> None:
        with self.lock:
            self.log_file.write(json.dumps(entry) + "\n")

    def finish_request(self, request: socket.socket, client_address: tuple) -> None:
        """Read the ClientHello without consuming it, then let TLS happen."""
        request.settimeout(20)
        ja4 = ""
        try:
            deadline, data = time.time() + 5, b""
            while time.time() < deadline:
                data = request.recv(16384, socket.MSG_PEEK)
                if not data or (len(data) >= 5 and len(data) >= record_length(data)):
                    break
                time.sleep(0.005)
            ja4 = from_client_hello(data)
        except (ValueError, OSError):
            pass                              # not TLS: the handshake will refuse it
        try:
            tls = self.context.wrap_socket(request, server_side=True)
            tls.settimeout(300)               # some visitors take their time
        except (ssl.SSLError, OSError):
            return
        try:
            type("Client", (Handler,), {"ja4": ja4})(tls, client_address, self)
        except (ssl.SSLError, OSError):
            pass
        finally:
            tls.close()

    def handle_error(self, request: object, client_address: object) -> None:
        pass


def find_openssl() -> str:
    beside_git = Path("C:/Program Files/Git/usr/bin/openssl.exe")     # Git for Windows brings one
    return shutil.which("openssl") or (str(beside_git) if beside_git.exists() else "")


def certificate() -> tuple[Path, Path]:
    cert, key = HERE / "cert.pem", HERE / "key.pem"
    if not cert.exists() or not key.exists():
        openssl = find_openssl()
        if not openssl:
            sys.exit("openssl was not found. Install Git for Windows (it brings one), or openssl itself.")
        command = [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
                   "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                   "-keyout", str(key), "-out", str(cert)]
        try:
            subprocess.run(command, check=True, capture_output=True)
        except subprocess.CalledProcessError as error:
            sys.exit(f"openssl failed: {error.stderr.decode(errors='replace')}")
    return cert, key


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--log", type=Path, default=HERE / "access.jsonl")
    options = parser.parse_args()
    try:
        shop = Shop(options.port, options.log, certificate())
    except OSError as error:
        sys.exit(f"port {options.port} is not free ({error.strerror}). Is the shop already running?")
    print(f"https://localhost:{options.port}  (log: {options.log}, Ctrl+C to stop)")
    try:
        shop.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
