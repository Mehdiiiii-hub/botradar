"""JA4: the fingerprint of a TLS client, from its first message.

Before any HTTP is sent, a client lists the ciphers and extensions it knows.
Chrome, Firefox and Python do not send the same list, so this list says which
program is speaking whatever the user agent claims.

Written from the public specification (JA4 is BSD 3-Clause, by FoxIO):
https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}
SNI, SIGNATURES, ALPN, SUPPORTED_VERSIONS = 0x0000, 0x000D, 0x0010, 0x002B
SHAPE = re.compile(r"^([qtd])(\d\d|s\d|d\d)([di])(\d\d)(\d\d)(..)_([0-9a-f]{12})_([0-9a-f]{12})$")


@dataclass(frozen=True)
class Shape:
    """What the readable part of a JA4 says."""

    transport: str
    tls: str
    alpn: str

    @property
    def modern_browser(self) -> bool:
        """Every current browser offers TLS 1.3 and HTTP/2 or HTTP/3."""
        return self.tls == "13" and self.alpn in ("h2", "h3")


def shape(ja4: str) -> Shape | None:
    match = SHAPE.match(ja4)
    return Shape(match[1], match[2], match[6]) if match else None


def _grease(value: int) -> bool:
    # Reserved values (0x0a0a, 0x1a1a...) that Chrome adds at random on purpose.
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def _short_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text else "0" * 12


def _alpn_code(first: bytes) -> str:
    if not first:
        return "00"
    ends = first[:1] + first[-1:]
    if all(48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122 for b in ends):
        return ends.decode()
    return first.hex()[0] + first.hex()[-1]


def fingerprint(version: int, ciphers: list[int], extensions: list[int],
                signatures: list[int], alpn: bytes, transport: str = "t") -> str:
    ciphers = [c for c in ciphers if not _grease(c)]
    extensions = [e for e in extensions if not _grease(e)]
    start = (f"{transport}{VERSIONS.get(version, '00')}{'d' if SNI in extensions else 'i'}"
             f"{min(len(ciphers), 99):02d}{min(len(extensions), 99):02d}{_alpn_code(alpn)}")
    cipher_part = ",".join(sorted(f"{c:04x}" for c in ciphers))
    extension_part = ",".join(sorted(f"{e:04x}" for e in extensions if e not in (SNI, ALPN)))
    if extension_part and signatures:
        extension_part += "_" + ",".join(f"{s:04x}" for s in signatures if not _grease(s))
    return f"{start}_{_short_hash(cipher_part)}_{_short_hash(extension_part)}"


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def take(self, size: int) -> bytes:
        if self.at + size > len(self.data):
            raise ValueError("truncated ClientHello")
        self.at += size
        return self.data[self.at - size:self.at]

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def block(self, size: int) -> bytes:
        """A field that starts with its own length."""
        return self.take(self.number(size))


def _pairs(data: bytes) -> list[int]:
    return [int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data) - 1, 2)]


def record_length(data: bytes) -> int:
    """How many bytes the first TLS record needs, header included."""
    if len(data) < 5 or data[0] != 0x16:
        raise ValueError("not a TLS handshake")
    return 5 + int.from_bytes(data[3:5], "big")


def from_client_hello(record: bytes) -> str:
    """The JA4 of a raw TLS record holding a ClientHello."""
    if len(record) < 5 or record[0] != 0x16:
        raise ValueError("not a TLS handshake")
    reader = _Reader(record[5:])
    if reader.number(1) != 0x01:
        raise ValueError("not a ClientHello")
    hello = _Reader(reader.block(3))
    version = hello.number(2)
    hello.take(32)                       # random
    hello.block(1)                       # session id
    ciphers = _pairs(hello.block(2))
    hello.block(1)                       # compression
    extensions, signatures, alpn = [], [], b""
    if hello.at < len(hello.data):
        body = _Reader(hello.block(2))
        while body.at < len(body.data):
            kind, content = body.number(2), _Reader(body.block(2))
            extensions.append(kind)
            if kind == SUPPORTED_VERSIONS:
                offered = [v for v in _pairs(content.block(1)) if not _grease(v)]
                version = max(offered, default=version)
            elif kind == SIGNATURES:
                signatures = _pairs(content.block(2))
            elif kind == ALPN:
                names = _Reader(content.block(2))
                alpn = names.block(1) if names.data else b""
    return fingerprint(version, ciphers, extensions, signatures, alpn)
