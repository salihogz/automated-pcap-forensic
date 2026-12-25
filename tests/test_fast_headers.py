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
from modules.app_layer.reader import AppReader
from modules.fast_headers import HeaderReader, as_ethernet
from modules.parser import PCAPParser

# Scapy'nin tanıdığı portlar, yalnızca port kuralıyla tanınanlar ve serbest portlar.
PORTS = [
    0, 20, 21, 22, 53, 67, 68, 80, 88, 123, 135, 137, 138, 139, 161, 162, 443, 445, 4789, 5353, 6000, 8080, 8443,
    40000, 65535,
]
PAYLOADS = [
    b"",
    b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
    b"\x16\x03\x01\x00\x05hello",
    bytes.fromhex("302602010104067075626c6963a019020101020100020100300e300c06082b060102010101000500"),  # SNMP
    b"\x00\x00\x00\x24\xfeSMB" + bytes(32),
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

    read_fragment = read


def _frame(rng: random.Random) -> bytes:
    """Çoğu sıradan, bir kısmı bilerek bozuk bir Ethernet çerçevesi üretir."""
    payload = rng.choice([*PAYLOADS, rng.randbytes(rng.randrange(60))])
    protocol = rng.choice([6, 6, 6, 17, 17, 1, 47, 58])
    ports = struct.pack("!HH", rng.choice(PORTS), rng.choice(PORTS))
    if protocol == 1:
        ports = bytes([rng.choice([0, 8, 8, 3, 11, 18]), 0]) + ports[2:]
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
        fragment = rng.choice([0] * 8 + [0x4000, 0x8000, 0x2000, 0x2000, 0x2001, 1, 2])
        packet = struct.pack("!BBHHHBBH", version, 0, length, 1, fragment, 64, protocol, 0)
        packet += bytes([10, 0, 0, rng.randrange(1, 9), 8, 8, 8, 8])
        ether_type = 0x0800
    if rng.random() < 0.05:
        ether_type = rng.choice([0x8100, 0x0806, 100])

    tags = b""
    if rng.random() < 0.15:
        for _ in range(rng.choice([1, 1, 2, 3])):
            tags += struct.pack("!HH", rng.choice([0x8100, 0x8100, 0x88A8]), rng.randrange(65536))
    frame = b"\x02" * 12 + tags + struct.pack("!H", ether_type) + packet + segment + b"\x00" * rng.choice([0, 0, 6])
    return frame[: rng.randrange(1, len(frame))] if rng.random() < 0.15 else frame


def _parse(frame: bytes, headers, linktype: int = 1) -> object:
    """Paketin kendisi ve rapora not düşüren bütün sayaçlar."""
    metadata = SimpleNamespace(sec=1_700_000_000, usec=123_456, wirelen=len(frame), caplen=len(frame))
    parser = PCAPParser("x.pcap")
    info = parser._parse_record(frame, metadata, SimpleNamespace(linktype=linktype), headers, 1, AppReader())
    parser._fragments.finish()
    return (
        info, parser._tunnels, parser._opaque, parser._unread, parser._joined, parser._fragments.incomplete,
        parser._fragments.rejected,
    )


def _as_linktype(frame: bytes, linktype: int) -> bytes:
    """Ethernet çerçevesini `tcpdump -i any` (113, 276) ya da ham IP (101) kaydına çevirir."""
    if linktype == 113:
        return b"\x00\x00\x00\x01\x00\x06" + frame[6:12] + b"\x00\x00" + frame[12:]
    if linktype == 276:
        return frame[12:14] + b"\x00\x00\x00\x00\x00\x02\x00\x01\x00\x06" + frame[6:12] + b"\x00\x00" + frame[14:]
    return frame[14:]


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


def test_length_is_what_was_captured_not_what_scapy_rebuilds():
    """Bozuk RPC içeriğini Scapy 8 bayt uzatarak yeniden kuruyor, paket boyu fazla sayılıyordu."""
    frame = bytes.fromhex(
        "02020202020202020202020286dd6000000000240640005c0000000000000000ffff01020304ff0200000000000000000000000000fb"
        "008712b5000000010000000256ce006400000000a833a0f20cb1a17072b047493fdb74f9"
    )
    assert _parse(frame, _ScapyOnly())[0].length == len(frame) == _parse(frame, HeaderReader())[0].length


@pytest.mark.parametrize("linktype", [113, 276, 101])
def test_cooked_and_raw_ip_captures_never_disagree_with_scapy(linktype):
    """`tcpdump -i any` ve VPN arayüzü kayıtları baştan sona Scapy ile okunuyordu."""
    rng = random.Random(linktype)
    headers = HeaderReader()
    fast = 0
    for _ in range(700):
        record = _as_linktype(_frame(rng), linktype) or b"\x45"  # boş kaydı parse() kendisi atlar
        frame = as_ethernet(record, linktype)
        fast += frame is not None and headers.read(frame) is not None
        assert repr(_parse(record, headers, linktype)) == repr(_parse(record, _ScapyOnly(), linktype)), record.hex()
    assert fast > 100


def test_fragmented_datagrams_never_disagree_with_scapy(tmp_path):
    """Parçalar hızlı yolda da birleşir; iki yoldan gelen parçalar aynı datagrama sayılır."""
    rng = random.Random(7)
    records = []
    for identity in range(400):
        frame = _frame(rng)
        if frame[12:15] != b"\x08\x00\x45" or len(frame) < 60:
            continue
        body = frame[34:] * rng.choice([1, 1, 3])
        size = rng.choice([8, 16, 24, 40])
        pieces = [(at, body[at:at + size]) for at in range(0, len(body), size)]
        if rng.random() < 0.3:
            rng.shuffle(pieces)
        for at, piece in pieces:
            more = 0x2000 if at + size < len(body) else 0
            head = struct.pack("!BBHHH", 0x45, 0, 20 + len(piece), identity, more | at // 8) + frame[22:34]
            # Bir kısmı VLAN etiketlidir: o parçalar Scapy yolundan geçer.
            tag = b"\x81\x00\x00\x05" if rng.random() < 0.2 else b""
            if rng.random() > 0.03:
                records.append(frame[:12] + tag + b"\x08\x00" + head + piece + bytes(rng.choice([0, 0, 6])))
    path = tmp_path / "parca.pcap"
    with path.open("wb") as file:
        file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for at, record in enumerate(records):
            file.write(struct.pack("<IIII", 1_700_000_000 + at // 50, at % 50 * 20_000, len(record), len(record)))
            file.write(record)

    parser, slow = PCAPParser(path), PCAPParser(path)
    packets = parser.parse()
    with patch.object(HeaderReader, "read", return_value=None), patch.object(
        HeaderReader, "read_fragment", return_value=None
    ):
        assert repr(packets) == repr(slow.parse())
    assert parser.capture_notes == slow.capture_notes
    assert sum(packet.src_port is not None for packet in packets) > 40


def _dns_name(rng: random.Random, *, after_question: bool = True) -> bytes:
    if after_question and rng.random() < 0.5:
        # Sorudaki ada gösterici; bazen ileriye, kendine ya da başlığın içine.
        return struct.pack("!H", 0xC000 | (12 if rng.random() < 0.95 else rng.choice([16, 5, 40, 60, 500])))
    labels = [rng.choice([b"www", b"example", b"com", b"tr", b"a.b", b"\xc3\xa7", b"\xff\x00", b"x" * 63])
              for _ in range(rng.choice([1, 2, 3, 4] * 8 + [0]))]
    ending = b"\xc0\x0c" if after_question and rng.random() < 0.2 else b"\x00"
    return b"".join(bytes([len(label)]) + label for label in labels) + ending


def _dns_record(rng: random.Random) -> bytes:
    kind = rng.choice([1, 1, 28, 5, 2, 12, 15, 16, 6, 41] * 5 + [33, 65, 10, 250, 999])
    data = {
        1: rng.randbytes(4), 28: rng.randbytes(16), 5: _dns_name(rng), 2: _dns_name(rng), 12: _dns_name(rng),
        15: b"\x00\x0a" + _dns_name(rng), 16: b"\x03abc" * rng.randrange(3),
        6: _dns_name(rng) + _dns_name(rng) + rng.randbytes(20), 41: rng.choice([b""] * 6 + [b"\x00\x0a\x00\x02ab"]),
    }.get(kind, rng.randbytes(rng.randrange(12)))
    if rng.random() < 0.02:
        data = data[:-1] if rng.random() < 0.5 else data + b"\x01"
    length = len(data) if rng.random() < 0.98 else rng.randrange(40)
    header = struct.pack("!HHIH", kind, rng.choice([1, 0x8001, 4096]), rng.randrange(9999), length)
    return _dns_name(rng) + header + data


def _dns_frame(rng: random.Random) -> bytes:
    """Çoğu geçerli, bir kısmı bilerek bozuk bir DNS çerçevesi (UDP ya da TCP) üretir."""
    counts = [rng.choice([0, 0, 1, 1, 2, 4]) for _ in range(3)]
    records = b"".join(_dns_record(rng) for _ in range(sum(counts)))
    if rng.random() < 0.03:
        counts[rng.randrange(3)] = rng.randrange(120)
    questions = rng.choice([1] * 18 + [0, 2])
    message = struct.pack("!HHHHHH", 7, rng.randrange(65536), questions, *counts)
    message += _dns_name(rng, after_question=rng.random() < 0.05)
    message += struct.pack("!HH", rng.choice([1, 16, 28, 33, 65, 255, 65399]), 1) + records
    if rng.random() < 0.05:
        message += rng.randbytes(rng.randrange(6))
    if rng.random() < 0.05:
        message = message[: rng.randrange(len(message))]

    ports = rng.choice(
        [(53, 40000), (40000, 53)] * 4
        + [(53, 53), (53, 5353), (53, 443), (5353, 5353), (5353, 5353), (40000, 5353), (5353, 443)]
    )
    honest_length = rng.random() < 0.95
    if rng.random() < 0.3:
        protocol = 6
        message = b"" if rng.random() < 0.2 else message
        length = len(message) if honest_length else rng.randrange(80)
        segment = struct.pack("!HHIIHHHH", *ports, 1, 2, 5 << 12 | 0x18, 100, 0, 0)
        segment += struct.pack("!H", length) + message if message else b""
    else:
        protocol = 17
        segment = struct.pack("!HHHH", *ports, 8 + len(message) if honest_length else rng.randrange(80), 0) + message
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(segment), 1, 0, 64, protocol, 0)
    packet = header + bytes([10, 0, 0, 1, 8, 8, 8, 8])
    frame = b"\x02" * 12 + rng.choice([b"", b"", b"\x81\x00\x00\x05"]) + b"\x08\x00" + packet + segment
    return frame + b"\x00" * rng.choice([0, 0, 0, 6])


def test_fast_dns_never_disagrees_with_scapy():
    rng = random.Random(2027)
    headers = HeaderReader()
    fast = answered = 0
    for _ in range(3000):
        frame = _dns_frame(rng)
        fields = headers.read(frame)
        fast += fields is not None
        answered += bool(fields and fields.dns and fields.dns.answers)
        assert repr(_parse(frame, headers)) == repr(_parse(frame, _ScapyOnly())), frame.hex()

    # Boş geçme koruması: iki yol ve yanıt kayıtları gerçekten sınanmış olmalı.
    assert 500 < fast < 2500
    assert answered > 100


@pytest.mark.parametrize(
    ("sport", "dport", "expected"),
    [
        (50000, 443, "TLS"),
        (80, 50000, "HTTP"),
        (50000, 22, "SSH"),
        (50000, 6000, None),
        # Scapy'nin içerik okuması gereken ya da iki tanınan port içeren paketler.
        (50000, 53, "scapy"),  # yükü geçerli bir DNS mesajı değil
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
    assert (packet[0].dst_port, packet[0].application_protocol) == (443, "TLS")


@pytest.mark.parametrize("layer", [TCP, UDP])
def test_port_independent_scapy_rule_disables_the_fast_path(layer, monkeypatch):
    """Scapy porttan bağımsız bir kural kazanırsa hiçbir port güvenli sayılamaz."""
    assert fast_headers._dissected_ports(layer)
    monkeypatch.setattr(layer, "payload_guess", [*layer.payload_guess, ({}, UDP)])
    assert fast_headers._dissected_ports(layer) is None
    if layer is TCP:
        assert HeaderReader().read(_tcp_frame(50000, 6000)) is None
