# tests/test_traffic_tables.py
"""En büyük bağlantılar ve TLS ile gidilen adlar tabloları."""
import csv
import json

import config
from modules.analysis import analyze_packets
from modules.app_layer.reader import TlsHandshake
from modules.app_layer.tls import ClientHello
from modules.exporters.base import ExportPayload
from modules.exporters.csv_exporter import CSVExporter
from modules.exporters.json_exporter import JSONExporter
from modules.exporters.pdf_exporter import PDFExporter
from modules.models import PacketInfo
from modules.presentation import build_traffic_tables
from modules.reporter import Reporter
from modules.threat_detector import ThreatDetector

CLIENT, SERVER = "10.0.0.5", "93.184.0.1"


def _tcp(at: float, port: int, length: int = 100, flags: str = "PA", reverse: bool = False, app=None) -> PacketInfo:
    ends = (SERVER, CLIENT, 443, port) if reverse else (CLIENT, SERVER, port, 443)
    return PacketInfo(
        1, 1_700_000_000.0 + at, ends[0], ends[1], False, "IPv4", "TCP", "TLS", length, ends[2], ends[3], flags,
        app=app,
    )


def _hello(port: int, sni: str | None, ja4: str = "t13d_a_b") -> PacketInfo:
    return _tcp(port, port, app=TlsHandshake(client_hello=ClientHello(sni, "TLS 1.3", True, ja4)))


def _analyze(packets):
    return analyze_packets(packets, use_intel=False)


def test_connections_are_sorted_by_bytes_in_both_directions():
    packets = [
        _tcp(0, 1001, 60, "S"), _tcp(1, 1001, 60, "SA", reverse=True), _tcp(4, 1001, 500),
        _tcp(5, 1002, 300), _tcp(6, 1002, 9000, reverse=True),
    ]

    large, small = _analyze(packets).statistics.top_connections

    assert (large.src_port, large.sent_bytes, large.received_bytes, large.saw_start) == (1002, 300, 9000, False)
    assert (small.src_port, small.sent_bytes, small.received_bytes, small.packets) == (1001, 560, 60, 3)
    assert (small.duration, small.saw_start, large.total_bytes) == (4.0, True, 9300)


def test_only_the_largest_connections_are_kept(monkeypatch):
    monkeypatch.setattr(config, "TOP_N_CONNECTIONS", 2)

    top = _analyze([_tcp(i, 1000 + i, 100 + i) for i in range(5)]).statistics.top_connections

    assert [c.total_bytes for c in top] == [104, 103]


def test_table_failure_does_not_lose_the_findings(monkeypatch):
    def broken(_flows):
        raise RuntimeError("bozuk")

    broken.__name__ = "largest_connections"
    monkeypatch.setattr("modules.threat_detector.largest_connections", broken)
    detector = ThreatDetector()

    detector.detect([_tcp(0, 1001)])

    assert [failure.rule for failure in detector.failed_rules] == ["largest_connections"]
    assert detector.top_connections == []


def test_sites_are_counted_per_name_and_fingerprint(monkeypatch):
    monkeypatch.setattr(config, "TOP_N_TLS_SITES", 2)
    packets = [
        _hello(1, "b.example"), _hello(2, "A.example."), _hello(3, "a.example"),
        _hello(4, "a.example", ja4="t12d_c_d"), _hello(5, None),
    ]

    statistics = _analyze(packets).statistics

    first, second = statistics.tls_sites
    assert (first.name, first.ja4, first.connections, first.clients, first.servers) == (
        "a.example", "t13d_a_b", 2, 1, 1)
    assert second.name == "b.example"
    assert statistics.tls_site_count == 4


def test_empty_tables_are_not_shown():
    statistics = _analyze([]).statistics
    assert build_traffic_tables(statistics) == []


def test_tables_reach_every_output(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "REPORTS_DIR", tmp_path / "reports")
    source = tmp_path / "a.pcap"
    source.write_bytes(b"x")
    result = _analyze([_hello(1001, "<b>kotu\x1b.example"), _tcp(1002, 1001, 5000, reverse=True), _hello(9, None)])
    payload = ExportPayload.build(
        statistics=result.statistics, findings=result.findings, threat_intel={}, source_file=source,
        analysis_duration=1.0, details=result.details,
    )

    connections, sites = build_traffic_tables(result.statistics)
    assert connections.rows[0][1:3] == ("10.0.0.5:1001 (*)", "93.184.0.1:443")
    assert all(len(row) == len(table.header) for table in (connections, sites) for row in table.rows)
    assert ("(ad yok)", "t13d_a_b", "1", "1", "1") in sites.rows

    html = Reporter().generate(
        statistics=result.statistics, findings=result.findings, threat_intel={}, source_file=source,
        analysis_duration=1.0, details=result.details,
    ).read_text(encoding="utf-8")
    assert "En Büyük Bağlantılar" in html and "TLS ile Bağlanılan Adlar" in html
    assert "<b>kotu" not in html and "\x1b" not in html and "t13d_a_b" in html

    [json_path] = JSONExporter().export(payload, tmp_path)
    statistics = json.loads(json_path.read_text(encoding="utf-8"))["statistics"]
    assert statistics["top_connections"][0]["received_bytes"] == 5000
    assert statistics["tls_sites"][0]["ja4"] == "t13d_a_b"

    rows = []
    for path in CSVExporter().export(payload, tmp_path):
        if path.name.endswith("_statistics.csv"):
            with path.open(encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.reader(handle))
    assert ["top_connection", "1.received_bytes", "5000"] in rows
    assert ["tls_site", "1.ja4", "t13d_a_b"] in rows

    [pdf_path] = PDFExporter().export(payload, tmp_path)
    assert pdf_path.stat().st_size > 1000


def test_ipv6_endpoint_is_bracketed():
    packet = PacketInfo(1, 1_700_000_000.0, "2001:db8::1", "2001:db8::2", True, "IPv6", "UDP", None, 90, 5000, 53, None)

    [table] = build_traffic_tables(_analyze([packet]).statistics)

    assert table.rows[0][1:3] == ("[2001:db8::1]:5000 (*)", "[2001:db8::2]:53")
