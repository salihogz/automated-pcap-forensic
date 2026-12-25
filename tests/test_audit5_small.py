# tests/test_audit5_small.py
"""Beşinci denetimin küçük bulguları: B-26, B-28, B-29 ve B-30."""
import struct
from pathlib import Path

import pytest
from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

from modules.analysis import analyze
from modules.exporters import ExportPayload
from modules.exporters.pdf_exporter import PDFExporter
from modules.models import AnalysisDetails
from modules.parser import PCAPParser
from modules.presentation import describe_settings
from modules.statistics import build_general_statistics
from tests.test_audit2_parsing import _parse
from tests.test_audit3_rules import CLIENT, OUTSIDE, SERVER, T0, _packet

ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


# --- B-26: pcapng arayüzünün saat farkı ---


def _block(kind, body, endian):
    length = len(body) + 12
    return struct.pack(f"{endian}II", kind, length) + body + struct.pack(f"{endian}I", length)


def _pcapng(offsets, endian="<", kind=6, resolution=6):
    """Her arayüzden bir paket; damgalar gerçek zamandan arayüzün farkı kadar geridedir."""
    data = _block(0x0A0D0D0A, struct.pack(f"{endian}IHHq", 0x1A2B3C4D, 1, 0, -1), endian)
    for offset in offsets:
        options = struct.pack(f"{endian}HHB3x", 9, 1, resolution)
        if offset is not None:
            options += struct.pack(f"{endian}HHq", 14, 8, offset)
        data += _block(1, struct.pack(f"{endian}HHI", 1, 0, 65535) + options + bytes(4), endian)
    for number, offset in enumerate(offsets):
        frame = bytes(ETHER / IP(src=CLIENT, dst=SERVER) / TCP(dport=80 + number))
        stamp = round((T0 + number - (offset or 0)) * 10**resolution)
        head = struct.pack(f"{endian}I", number) if kind == 6 else struct.pack(f"{endian}HH", number, 0)
        head += struct.pack(f"{endian}4I", stamp >> 32, stamp & 0xFFFFFFFF, len(frame), len(frame))
        data += _block(kind, head + frame + bytes(-len(frame) % 4), endian)
    return data


@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("kind", [6, 2])
@pytest.mark.parametrize("resolution", [6, 9])
def test_interface_time_offset_is_added(tmp_path, endian, kind, resolution):
    path = tmp_path / "a.pcapng"
    path.write_bytes(_pcapng([3600, None, -7200], endian, kind, resolution))
    assert [packet.epoch_time for packet in PCAPParser(path).parse()] == [T0, T0 + 1, T0 + 2]


# --- B-28: rastlantıyla tünel portunu seçen istemci ---


def _notes(tmp_path, src_port, dst_port, payload):
    return _parse(tmp_path, [ETHER / IP(src=CLIENT, dst=OUTSIDE) / UDP(sport=src_port, dport=dst_port) / payload])[1]


def test_source_port_alone_does_not_make_a_dns_query_a_tunnel(tmp_path):
    query = DNS(id=1, qd=DNSQR(qname="ornek.com"))
    esp = Raw(b"\x12\x34\x56\x78" + bytes(60))
    assert _notes(tmp_path, 4500, 53, query) == []
    ping = [ETHER / IP(src=CLIENT, dst=OUTSIDE) / ICMP()]
    assert len(_parse(tmp_path, ping)[0]) == 1  # portu olmayan paket düşmez
    assert "tünel" in _notes(tmp_path, 61234, 4500, esp)[0]
    # NAT arkasındaki istemciye dönen ESP yine tüneldir.
    assert "tünel" in _notes(tmp_path, 4500, 61234, esp)[0]


# --- B-29: yarım kalan son kayıt ---


@pytest.mark.parametrize("cut", [1, 20, 60])
def test_half_written_record_is_not_counted(tmp_path, cut):
    path = tmp_path / "a.pcap"
    wrpcap(str(path), [ETHER / IP() / UDP(sport=i, dport=9) / Raw(bytes(40)) for i in range(5)])
    path.write_bytes(path.read_bytes()[:-cut])
    parser = PCAPParser(path)
    assert len(parser.parse()) == 4
    [note] = parser.capture_notes
    assert "kesik" in note and "Yarım kalan son kayıt sayılmadı" in note


# --- B-30: PDF hücresine sığmayan ayar ---


def test_long_setting_does_not_prevent_the_pdf(tmp_path):
    pools = tuple(f"havuz{i}.ornek.com" for i in range(3000))
    settings = {"CRYPTOMINING_POOL_DOMAINS": pools}
    details = AnalysisDetails(settings=settings, changed_settings=settings)
    statistics = build_general_statistics([_packet(0, CLIENT, 1, SERVER, 80)])
    payload = ExportPayload.build(
        statistics=statistics, findings=[], threat_intel={}, source_file=Path("a.pcap"), analysis_duration=1.0,
        details=details,
    )
    [path] = PDFExporter().export(payload, tmp_path)
    assert path.stat().st_size > 1000
    [(_, short)], [(_, whole)] = describe_settings(details, 600), describe_settings(details)
    assert "3000 değer" in short and "DEĞİŞTİRİLDİ" in short and len(short) < 1500
    assert pools[-1] in whole and "…" not in whole


def test_dns_source_port_note_is_absent_from_the_report(tmp_path):
    path = tmp_path / "a.pcap"
    wrpcap(str(path), [
        ETHER / IP(src=CLIENT, dst=OUTSIDE) / UDP(sport=4500, dport=53) / DNS(id=i, qd=DNSQR(qname="ornek.com"))
        for i in range(5)
    ])
    assert analyze(path, use_intel=False).statistics.capture_notes == []
