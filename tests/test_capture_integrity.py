# tests/test_capture_integrity.py
"""
Delil bütünlüğü regresyonları: kesik/bozuk capture, kırpılmış paket, tünellenmiş
trafik ve bunların raporlara doğru yansıması.
"""
import gzip
from datetime import UTC, datetime

import pytest
from scapy.all import (
    GRE,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    ICMPv6EchoRequest,
    IPv6,
    PcapWriter,
    Raw,
    fragment,
    wrpcap,
    wrpcapng,
)

import config
from modules.charts import ChartBuilder
from modules.exporters import EXPORTERS, ExportError, ExportPayload
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.parser import PCAPParser
from modules.presentation import _EVIDENCE_LABELS, group_recurring_findings
from modules.reporter import Reporter
from modules.statistics import build_general_statistics

MACS = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}


def _packets(count=20):
    packets = []
    for i in range(count):
        packet = Ether(**MACS) / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=5000, dport=6000) / Raw(b"x" * 200)
        packet.time = 1_700_000_000 + i
        packets.append(packet)
    return packets


def _parse_one(tmp_path, packet):
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [Ether(**MACS) / packet])
    return PCAPParser(path).parse()[0]


@pytest.mark.parametrize(("suffix", "writer"), [("pcap", wrpcap), ("pcapng", wrpcapng)])
@pytest.mark.parametrize("cut", [3, 50, 150])
def test_truncated_capture_keeps_packets_and_leaves_a_note(tmp_path, suffix, writer, cut):
    path = tmp_path / f"x.{suffix}"
    writer(str(path), _packets())
    intact = PCAPParser(path)
    assert len(intact.parse()) == 20
    assert intact.capture_notes == []

    path.write_bytes(path.read_bytes()[:-cut])
    parser = PCAPParser(path)
    assert len(parser.parse()) >= 19
    assert len(parser.capture_notes) == 1
    assert "kesik ya da bozuk" in parser.capture_notes[0]


def test_corruption_in_the_middle_is_reported(tmp_path):
    """Scapy bozuk bir blok uzunluğunda sessizce durur; geride kalan veri fark edilmeli."""
    path = tmp_path / "x.pcapng"
    wrpcapng(str(path), _packets())
    data = bytearray(path.read_bytes())
    middle = data.index(b"\x06\x00\x00\x00", len(data) // 2)
    data[middle + 4 : middle + 8] = b"\x04\x00\x00\x00"
    path.write_bytes(data)
    parser = PCAPParser(path)
    assert 0 < len(parser.parse()) < 20
    assert parser.capture_notes


def test_gzip_compressed_capture_is_still_readable(tmp_path):
    plain = tmp_path / "plain.pcap"
    wrpcap(str(plain), _packets())
    compressed = gzip.compress(plain.read_bytes())
    path = tmp_path / "x.pcap"
    path.write_bytes(compressed)
    assert len(PCAPParser(path).parse()) == 20
    path.write_bytes(compressed[:-20])
    parser = PCAPParser(path)
    parser.parse()
    assert parser.capture_notes


@pytest.mark.parametrize(("wirelen", "expected"), [(1514, 1514), (0xFFFFFFF0, 96)])
def test_length_is_wire_length_unless_implausible(tmp_path, wirelen, expected):
    path = tmp_path / "snap.pcap"
    raw = bytes(_packets(1)[0])[:96]
    with PcapWriter(str(path), linktype=1) as writer:
        writer.write_header(raw)
        writer.write_packet(raw, sec=1_700_000_000, usec=0, caplen=96, wirelen=wirelen)
    assert PCAPParser(path).parse()[0].length == expected


def test_tunnelled_ports_are_not_attributed_to_the_outer_addresses(tmp_path):
    packet = _parse_one(
        tmp_path,
        IP(src="1.1.1.1", dst="2.2.2.2") / GRE() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=445),
    )
    assert (packet.src_ip, packet.transport_protocol, packet.dst_port) == ("1.1.1.1", "GRE", None)


def test_icmpv6_is_recognised(tmp_path):
    packet = _parse_one(tmp_path, IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest())
    assert (packet.transport_protocol, packet.icmp_type) == ("ICMPv6", 128)


def test_icmp_error_does_not_inherit_the_quoted_packet(tmp_path):
    quoted = IP(src="10.0.0.1", dst="10.0.0.9") / UDP(sport=40000, dport=53) / Raw(b"\0" * 12)
    packet = _parse_one(tmp_path, IP(src="10.0.0.9", dst="10.0.0.1") / ICMP(type=3, code=3) / quoted)
    assert (packet.transport_protocol, packet.application_protocol, packet.dst_port) == ("ICMP", None, None)


def test_later_ip_fragments_keep_their_protocol(tmp_path):
    path = tmp_path / "f.pcap"
    parts = fragment(IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1, dport=2) / Raw(b"x" * 3000))
    wrpcap(str(path), [Ether(**MACS) / part for part in parts])
    assert {p.transport_protocol for p in PCAPParser(path).parse()} == {"UDP"}


# --- Raporlara yansıma ---


def _payload(tmp_path, findings=(), notes=()):
    source = tmp_path / "evidence.pcap"
    source.write_bytes(b"x")
    packet = PacketInfo(1, 1.7e9, "10.0.0.1", "10.0.0.2", False, "IPv4", "UDP", None, 60, 1, 2, None)
    statistics = build_general_statistics([packet])
    statistics.capture_notes = list(notes)
    return ExportPayload.build(
        statistics=statistics, findings=findings, threat_intel={}, source_file=source, analysis_duration=1.0
    )


def _finding(rule="SEC-SYN-FLOOD-001", severity=ThreatSeverity.HIGH, timestamp=1.7e9, **evidence):
    return ThreatFinding(rule, "t", severity, "d", evidence, "VARIOUS", "10.0.0.1", timestamp)


def test_capture_notes_reach_every_output(tmp_path, monkeypatch):
    from pypdf import PdfReader

    monkeypatch.setattr(config, "REPORTS_DIR", tmp_path / "out")
    note = "Capture kesik <b>not</b>"
    payload = _payload(tmp_path, notes=[note])
    written = [p for exporter in EXPORTERS.values() for p in exporter().export(payload, tmp_path / "out")]
    text = {p.name.split("_", 2)[2]: p for p in written}  # "evidence_<özet>_" atılır
    assert note in text["report.json"].read_text(encoding="utf-8")
    assert note in text["statistics.csv"].read_text(encoding="utf-8-sig")
    assert "Capture kesik" in PdfReader(text["report.pdf"]).pages[0].extract_text()
    html = Reporter().generate(payload.statistics, [], {}, payload.source_file, 1.0).read_text(encoding="utf-8")
    assert "Capture kesik &lt;b&gt;not&lt;/b&gt;" in html


def test_pdf_survives_evidence_taller_than_a_page(tmp_path):
    from pypdf import PdfReader

    domains = [{"domain": f"{i}" + "a.b" * 80, "length": 241} for i in range(10)]
    payload = _payload(tmp_path, [_finding("SEC-LONG-DOMAIN-001", domains=domains)])
    (path,) = EXPORTERS["pdf"]().export(payload, tmp_path)
    text = "".join("".join(page.extract_text() for page in PdfReader(path).pages).split())
    assert all(f"{i}a.ba.b" in text for i in range(10))


def test_pdf_layout_failure_becomes_export_error(tmp_path, monkeypatch):
    from reportlab.platypus.doctemplate import LayoutError

    import modules.exporters.pdf_exporter as pdf

    def explode(*_args, **_kwargs):
        raise LayoutError("too large")

    monkeypatch.setattr(pdf.SimpleDocTemplate, "build", explode)
    with pytest.raises(ExportError, match="sayfa düzeni"):
        EXPORTERS["pdf"]().export(_payload(tmp_path), tmp_path)


def test_grouping_keeps_distinct_incidents_apart():
    findings = [_finding(target_port=80), _finding(target_port=443), _finding(target_port=80, timestamp=1.7e9 + 60)]
    grouped = group_recurring_findings(findings)
    assert [(f.evidence["target_port"], f.evidence.get("tekrar_sayisi")) for f in grouped] == [(80, 2), (443, None)]


def test_evidence_labels_are_unique():
    """Gruplanmış satırda iki farklı değer aynı "İlk Görülme" adıyla çıkıyordu."""
    labels = [_EVIDENCE_LABELS[k] for k in (
        "first_seen_epoch", "last_seen_epoch", "ilk_gorulme", "son_gorulme", "tekrar_sayisi",
    )]
    assert len(set(labels)) == len(labels)
    mixed = [_finding(severity=ThreatSeverity.CRITICAL), _finding(timestamp=1.7e9 + 60)]
    assert len(group_recurring_findings(mixed)) == 2


def test_timeline_chart_survives_a_timestamp_outside_the_calendar():
    """Bozuk zaman damgalı tek paket HTML ve PDF raporunun tamamını düşürüyordu."""
    image, table = ChartBuilder().timeline_chart({1000.0: 5, 1636401600000.0: 1, 1e300: 1})
    assert image and [row.value for row in table] == ["5", "1", "1"]
    assert table[1].label == "1636401600000"


def test_timeline_chart_shows_silence_and_stays_bounded():
    width, bins = ChartBuilder._resample_timeline([(1000.0, 5), (1001.0, 1), (1010.0, 7)])
    assert (width, len(bins)) == (1, 11)
    assert [count for _, count in bins] == [5, 1, 0, 0, 0, 0, 0, 0, 0, 0, 7]

    _, bins = ChartBuilder._resample_timeline([(1000.0, 5), (4e9, 7)])
    assert len(bins) <= config.TIMELINE_CHART_MAX_POINTS + 1
    assert sum(count for _, count in bins) == 12


def test_report_metadata_time_carries_utc_offset():
    from modules.reporter import ReportMetadata

    generated = ReportMetadata(source_file="x", analysis_duration_seconds=1.0).generated_at
    assert generated.utcoffset() is not None
    assert abs((datetime.now(UTC) - generated).total_seconds()) < 60


def test_pdf_lists_evidence_line_by_line_under_readable_headers(tmp_path, monkeypatch):
    """Liste kanıtları birbirine yapışmamalı; başlık yazısı koyu şerit üstünde açık renk olmalı."""
    from reportlab.lib import colors

    import modules.exporters.pdf_exporter as pdf

    tables = []
    original = pdf.Table

    def spy(data, *args, **kwargs):
        tables.append(data)
        return original(data, *args, **kwargs)

    monkeypatch.setattr(pdf, "Table", spy)
    finding = _finding(sampled_queries=["a.evil.com", "b.evil.com"])
    EXPORTERS["pdf"]().export(_payload(tmp_path, [finding]), tmp_path)
    header, row = next(t for t in tables if len(t[0]) == 5)
    assert all(cell.style.textColor == colors.white for cell in header)
    assert "a.evil.com<br/>b.evil.com" in row[4].text


@pytest.mark.parametrize("chart", ["protocol", "layered"])
def test_log_axis_labels_are_plain_numbers(monkeypatch, chart):
    """mathtext kapalıyken log ekseni ham "$\\mathdefault{10^{2}}$" basıyordu."""
    labels = []

    def capture(fig):
        fig.canvas.draw()
        labels.extend(t.get_text() for t in fig.axes[0].get_xticklabels(which="both"))
        return "png"

    monkeypatch.setattr(ChartBuilder, "_to_base64", staticmethod(capture))
    counts = {"TLS": 50_000, "NTP": 3}
    if chart == "protocol":
        ChartBuilder().protocol_distribution_chart(counts)
    else:
        ChartBuilder().layered_protocol_chart(counts, counts, counts)
    assert "1,000" in labels
    assert not any("$" in label for label in labels)
