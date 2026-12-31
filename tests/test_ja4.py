import ssl

import pytest

from botradar import ja4

# From the public specification.
CIPHERS = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014,
           0x009C, 0x009D, 0x002F, 0x0035]
EXTENSIONS = [0x001B, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002D, 0x000D, 0x0005, 0x0023, 0x0012,
              0x002B, 0xFF01, 0x000B, 0x000A, 0x0015]
SIGNATURES = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]


def test_the_example_of_the_specification():
    assert ja4.fingerprint(0x0304, CIPHERS, EXTENSIONS, SIGNATURES, b"h2") == \
        "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_without_signature_algorithms():
    assert ja4.fingerprint(0x0304, CIPHERS, EXTENSIONS, [], b"h2").endswith("_6d807ffa2a79")


def test_grease_changes_nothing():
    noisy = ja4.fingerprint(0x0304, [0x0A0A, *CIPHERS], [0xFAFA, *EXTENSIONS, 0x1A1A], SIGNATURES, b"h2")
    assert noisy == ja4.fingerprint(0x0304, CIPHERS, EXTENSIONS, SIGNATURES, b"h2")


def test_order_changes_nothing():
    assert ja4.fingerprint(0x0304, CIPHERS[::-1], EXTENSIONS[::-1], SIGNATURES, b"h2") == \
        ja4.fingerprint(0x0304, CIPHERS, EXTENSIONS, SIGNATURES, b"h2")


def test_nothing_offered():
    assert ja4.fingerprint(0x0303, [], [], [], b"") == "t12i000000_000000000000_000000000000"


@pytest.mark.parametrize("alpn, code", [
    (b"", "00"), (b"h2", "h2"), (b"http/1.1", "h1"), (b"x", "xx"), (b"\xab", "ab"), (b"\x20", "20"),
    (b"\xab\xcd", "ad"), (b"\x20\x61", "21"), (b"\x30\xab", "3b"), (b"\x61\x20", "60"),
    (b"\x30\x31\xab\xcd", "3d"), (b"\x30\xab\xcd\x31", "01")])
def test_alpn_table_of_the_specification(alpn, code):
    assert ja4._alpn_code(alpn) == code


def client_hello(name="localhost", alpn=("h2", "http/1.1"), newest=None):
    context = ssl.create_default_context()
    if alpn:
        context.set_alpn_protocols(list(alpn))
    if newest:
        context.maximum_version = newest
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    connection = context.wrap_bio(incoming, outgoing, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        connection.do_handshake()
    return outgoing.read()


def test_a_real_client_hello():
    record = client_hello()
    assert ja4.record_length(record) == len(record)
    print_ = ja4.from_client_hello(record)
    assert ja4.shape(print_) == ja4.Shape("t", "13", "h2") and print_[3] == "d"
    assert ja4.from_client_hello(client_hello()) == print_       # random parts are left out


def test_what_python_really_offers_is_visible():
    assert ja4.shape(ja4.from_client_hello(client_hello(alpn=()))).alpn == "00"
    assert ja4.from_client_hello(client_hello(name="127.0.0.1"))[3] == "i"
    old = ja4.shape(ja4.from_client_hello(client_hello(newest=ssl.TLSVersion.TLSv1_2)))
    assert old.tls == "12" and not old.modern_browser


def test_broken_input_is_refused():
    record = client_hello()
    for data in (b"", b"GET / HTTP/1.1", record[:60], b"\x16\x03\x01\x00\x01\x02", record[:5]):
        with pytest.raises(ValueError):
            ja4.from_client_hello(data)


def test_shape_of_something_else():
    assert ja4.shape("") is None and ja4.shape("t13d1516h2") is None
