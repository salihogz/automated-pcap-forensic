"""Hızlı başlık yolunun Scapy ile aynı sonucu verdiğini doğrular.

Hızlı yol yanlış bir alan üretirse hiçbir şey çökmez; rapor sessizce yanlış olur.
Bu yüzden iki yol, bilerek bozulmuş paketler dahil binlerce çerçevede karşılaştırılır.
"""
import random
import struct
from ipaddress import ip_address
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from scapy.all import TCP, UDP

from modules import fast_headers
from modules.fast_headers import HeaderReader
from modules.parser import PCAPParser

# Scapy'nin tanıdığı portlar, yalnızca port kuralıyla tanınanlar ve serbest portlar.
PORTS = [0, 20, 21, 22, 53, 67, 80, 88, 123, 161, 443, 445, 4789, 5353, 6000, 8080, 8443, 40000, 65535]
PAYLOADS = [
    b"",
    b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
    b"\x16\x03\x01\x00\x05hello",
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03abc\x03com\x00\x00\x01\x00\x01",
]
TIMESTAMP = b"\x01\x01\x08\x0a"
TCP_OPTIONS = [
    b"",
    TIMESTAMP + b"\x00\x1d\x02\x00\x00\x00\x00\x1d",  # zaman damgasında rastlantısal 29
    b"\x02\x04\x05\xb4",
    b"\x1d\x03\x01\x01",  # bozuk TCP-AO: Scapy TCP katmanını düşürür
    b"\x05\x0a" + b"\x01" * 8 + b"\x00\x00",
]


class _ScapyOnly:
    def read(self, _frame):
        return None


def _frame(rng: random.Random) -> bytes:
    """Çoğu sıradan, bir kısmı bilerek bozuk bir Ethernet çerçevesi üretir."""
    payload = rng.choice([*PAYLOADS, rng.randbytes(rng.randrange(60))])
    protocol = rng.choice([6, 6, 6, 17, 17, 1, 47, 58])
    ports = struct.pack("!HH", rng.choice(PORTS), rng.choice(PORTS))
    if protocol == 6:
        options = rng.choice([*TCP_OPTIONS, rng.randbytes(4 * rng.randrange(11))])
        offset = 5 + len(options) // 4 if rng.random() < 0.9 else rng.randrange(16)
        segment = ports + struct.pack("!IIHHHH", 1, 2, offset << 12 | rng.randrange(4096), 100, 0, 0)
        segment += options + payload
    else:
        segment = ports + struct.pack("!HH", 8 + len(payload), 0) + payload

    honest_length = rng.random() < 0.85
    if rng.random() < 0.3:
        length = len(segment) if honest_length else rng.randrange(80)
        source = ip_address(rng.choice(["fe80::1", "::1", "::ffff:1.2.3.4", "2001:db8:0:0:1::1"]))
        packet = struct.pack("!IHBB", 6 << 28, length, protocol, 64) + source.packed + ip_address("ff02::fb").packed
        ether_type = 0x86DD
    else:
        length = 20 + len(segment) if honest_length else rng.randrange(90)
        version = rng.choice([0x45] * 12 + [0x40, 0x46, 0x65])
        fragment = rng.choice([0] * 8 + [0x4000, 0x8000, 0x2000, 1])
        packet = struct.pack("!BBHHHBBH", version, 0, length, 1, fragment, 64, protocol, 0)
        packet += bytes([10, 0, 0, rng.randrange(1, 9), 8, 8, 8, 8])
        ether_type = 0x0800
    if rng.random() < 0.05:
        ether_type = rng.choice([0x8100, 0x0806, 100])

    frame = b"\x02" * 12 + struct.pack("!H", ether_type) + packet + segment + b"\x00" * rng.choice([0, 0, 6])
    return frame[: rng.randrange(1, len(frame))] if rng.random() < 0.15 else frame


def _parse(frame: bytes, headers) -> object:
    metadata = SimpleNamespace(sec=1_700_000_000, usec=123_456, wirelen=len(frame), caplen=len(frame))
    return PCAPParser("x.pcap")._parse_record(frame, metadata, SimpleNamespace(linktype=1), headers, 1)


def _tcp_frame(sport: int, dport: int) -> bytes:
    segment = struct.pack("!HHIIHHHH", sport, dport, 1, 2, 5 << 12 | 0x18, 100, 0, 0) + b"veri"
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(segment), 1, 0, 64, 6, 0)
    return b"\x02" * 12 + b"\x08\x00" + header + bytes([10, 0, 0, 1, 8, 8, 8, 8]) + segment


def test_fast_path_never_disagrees_with_scapy():
    rng = random.Random(2026)
    headers = HeaderReader()
    fast = 0
    for _ in range(3000):
        frame = _frame(rng)
        fast += headers.read(frame) is not None
        assert repr(_parse(frame, headers)) == repr(_parse(frame, _ScapyOnly())), frame.hex()

    # Boş geçme koruması: hem hızlı yol hem Scapy yolu gerçekten sınanmış olmalı.
    assert 500 < fast < 2500


@pytest.mark.parametrize(
    ("sport", "dport", "expected"),
    [
        (50000, 443, "TLS"),
        (80, 50000, "HTTP"),
        (50000, 22, "SSH"),
        (50000, 6000, None),
        # Scapy'nin içerik okuması gereken ya da iki tanınan port içeren paketler.
        (50000, 53, "scapy"),
        (53, 443, "scapy"),
        (80, 443, "scapy"),
    ],
)
def test_only_unambiguous_ports_take_the_fast_path(sport, dport, expected):
    fields = HeaderReader().read(_tcp_frame(sport, dport))
    assert (fields.application_protocol if fields else "scapy") == expected


def test_unexpected_fast_path_error_falls_back_to_scapy():
    """Hızlı yoldaki bir hata paketi (kanıtı) düşürmemeli."""
    frame = _tcp_frame(50000, 443)
    with patch.object(HeaderReader, "read", side_effect=IndexError("simüle")):
        packet = _parse(frame, HeaderReader())
    assert packet == _parse(frame, HeaderReader())
    assert (packet.dst_port, packet.application_protocol) == (443, "TLS")


@pytest.mark.parametrize("layer", [TCP, UDP])
def test_port_independent_scapy_rule_disables_the_fast_path(layer, monkeypatch):
    """Scapy porttan bağımsız bir kural kazanırsa hiçbir port güvenli sayılamaz."""
    assert fast_headers._dissected_ports(layer)
    monkeypatch.setattr(layer, "payload_guess", [*layer.payload_guess, ({}, UDP)])
    assert fast_headers._dissected_ports(layer) is None
    if layer is TCP:
        assert HeaderReader().read(_tcp_frame(50000, 6000)) is None
