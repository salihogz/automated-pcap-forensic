# tests/test_partly_read_bodies.py
"""İstek gövdesinin okunmayan kısmı dört çıktıda da söylenir (2. denetim T4)."""
import csv
import gzip
import json

import pytest

from modules.analysis import analyze_packets
from modules.app_layer.http import MAX_BODY, read_http
from modules.exporters.base import ExportPayload
from modules.exporters.csv_exporter import CSVExporter
from modules.exporters.json_exporter import JSONExporter
from modules.models import PacketInfo
from modules.presentation import describe_partly_read


def _post(body: bytes, headers: str = "", declared: int | None = None) -> bytes:
    length = len(body) if declared is None else declared
    return f"POST /yukle HTTP/1.1\r\nHost: a\r\nContent-Length: {length}\r\n{headers}\r\n".encode() + body


def _packet(raw: bytes) -> PacketInfo:
    return PacketInfo(
        1, 1_700_000_000.0, "10.0.0.1", "10.0.0.2", False, "IPv4", "TCP", "HTTP", 60 + len(raw), 40000, 80, "PA",
        app=read_http(raw),
    )


@pytest.mark.parametrize(("raw", "expected"), [
    (_post(b"x" * MAX_BODY), False),
    (_post(b"x" * (MAX_BODY + 1)), True),
    (_post(b"x" * 10, declared=MAX_BODY + 1), True),  # kalanı kaydedilmemiş ya da henüz gelmemiş
    (_post(gzip.compress(b"x" * 5000), "Content-Encoding: gzip\r\n"), True),
    (_post(b"%x\r\n%s\r\n0\r\n\r\n" % (2000, b"x" * 2000), "Transfer-Encoding: chunked\r\n"), True),
    (b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", False),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n" + b"x" * 2000, False),  # yanıt gövdesi zaten saklanmaz
])
def test_only_long_request_bodies_are_marked(raw, expected):
    assert read_http(raw).body_cut is expected


def test_count_reaches_statistics_and_machine_outputs(tmp_path):
    raw = _post(b"x" * 3000)
    result = analyze_packets([_packet(raw), _packet(raw), _packet(_post(b"kisa"))], use_intel=False)

    assert result.statistics.partly_read_requests == 2
    assert result.statistics.capture_notes == []  # delil eksik değildir, seviye "analiz eksik" olmaz
    source = tmp_path / "kayit.pcap"
    source.write_bytes(b"x")
    payload = ExportPayload.build(
        source_file=source, statistics=result.statistics, findings=result.findings, threat_intel={},
        analysis_duration=1.0, details=result.details,
    )
    [json_path] = JSONExporter().export(payload, tmp_path)
    assert json.loads(json_path.read_text())["statistics"]["partly_read_requests"] == 2
    texts = [path.read_text(encoding="utf-8-sig") for path in CSVExporter().export(payload, tmp_path)]
    rows = [row for text in texts for row in csv.reader(text.splitlines())]
    assert ["summary", "partly_read_http_requests", "2"] in rows


def test_note_is_only_written_when_needed():
    assert describe_partly_read(0) == ""
    assert f"1,234 HTTP isteğinin gövdesi {MAX_BODY} bayttan" in describe_partly_read(1234)
