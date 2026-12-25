# tests/test_app_ja4.py
"""JA4 parmak izi; beklenen değerler FoxIO'nun yayımladığı teknik tanımdan ve tshark'tan alındı."""
import pytest

from modules.app_layer.ja4 import build_ja4
from modules.app_layer.tls import read_client_hello
from tests.test_app_tls import client_hello, extension, server_name, sized, supported


def _codes(text: str) -> list[int]:
    return [int(code, 16) for code in text.split(",")]


CIPHERS = _codes("1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035")
EXTENSIONS = _codes("001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015")
SIGNATURES = _codes("0403,0804,0401,0503,0805,0501,0806,0601")
PUBLISHED = "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_published_example():
    assert build_ja4(0x0304, CIPHERS, EXTENSIONS, SIGNATURES, b"h2") == PUBLISHED


def test_grease_and_order_do_not_change_the_fingerprint():
    """Chrome her bağlantıda uzantıları karıştırır ve GREASE ekler; iz yine aynı kalmalı."""
    ja4 = build_ja4(
        0x0304, [0x2A2A, *reversed(CIPHERS)], [0xFAFA, *reversed(EXTENSIONS), 0x0A0A], [0x1A1A, *SIGNATURES], b"h2"
    )
    assert ja4 == PUBLISHED


def test_signature_order_changes_the_fingerprint():
    assert build_ja4(0x0304, CIPHERS, EXTENSIONS, SIGNATURES[::-1], b"h2") != PUBLISHED


@pytest.mark.parametrize(("alpn", "expected"), [
    (b"", "00"), (b"h2", "h2"), (b"http/1.1", "h1"), (b"a", "aa"),
    (b"\xab", "ab"), (b"\xab\xcd", "ad"), (b"0\xab", "3b"), (b"\x30\x31\xab\xcd", "3d"),
])
def test_alpn_characters(alpn: bytes, expected: str):
    assert build_ja4(0x0303, [0x2F], [0, 16], [], alpn).split("_")[0] == f"t12d0102{expected}"


@pytest.mark.parametrize(("version", "expected"), [
    (0x0304, "13"), (0x0303, "12"), (0x0302, "11"), (0x0301, "10"), (0x0300, "s3"), (0x7F1C, "00"),
])
def test_empty_hello_and_versions(version: int, expected: str):
    assert build_ja4(version, [], [], [], b"") == f"t{expected}i000000_{'0' * 12}_{'0' * 12}"


def test_counts_stop_at_two_digits():
    assert build_ja4(0x0303, range(1, 151), range(1, 151), [], b"").startswith("t12i999900_")


def test_client_hello_carries_the_same_value():
    hello = client_hello(
        server_name(b"a.example"), extension(16, sized(sized(b"h2", 1) + sized(b"http/1.1", 1), 2)),
        extension(13, sized(b"\x04\x03\x08\x04", 2)), supported(0x0A0A, 0x0304, 0x0303),
    )
    expected = build_ja4(0x0304, [0x1301, 0x002F], [0, 16, 13, 43], [0x0403, 0x0804], b"h2")

    assert read_client_hello(hello).ja4 == expected
