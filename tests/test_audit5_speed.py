# tests/test_audit5_speed.py
"""Beşinci denetimin süre ve kaynak bulguları: B-13, B-14, B-15, B-16, B-18."""
import gzip
import http.server
import random
import struct
import threading
import time
from contextlib import contextmanager, suppress
from types import SimpleNamespace

import pytest
import requests
from scapy.all import DNS
from scapy.fields import PacketListField

import config
from modules import capture_stream
from modules.parser import PCAPParser
from modules.rules import tcp_dos
from modules.scapy_layers import read_dns_answers, read_dns_query
from modules.threat_detector import ThreatDetector
from modules.threat_intel import AbuseIPDBProvider, ProviderErrorCode, build_default_session
from tests.test_audit3_rules import _found, _get
from tests.test_fast_headers import _dns_frame, _parse, _ScapyOnly

# --- B-13 ---


def test_many_climbs_do_not_take_quadratic_time():
    packets = _get("/" + "../\\u00" * 4000)
    started = time.perf_counter()
    ThreatDetector().detect(packets)
    assert time.perf_counter() - started < 1.0


@pytest.mark.parametrize(("target", "found"), [
    ("/a?f=../x/../../etc/passwd", ["MEDIUM"]), ("/a?f=../../etc/passwd/../x", ["MEDIUM"]),
    ("/a?f=etc/passwd/../x", []), ("/a?f=../x", []),
])
def test_only_a_sensitive_name_after_the_climb_counts(target, found):
    assert [item.value for item in _found(_get(target), "SEC-TRAVERSAL-001")] == found


# --- B-14 ---


def test_packets_are_walked_once_for_all_services(monkeypatch):
    from tests.test_audit3_rules import _packet
    packets = []
    for host in range(3):
        for i in range(config.SLOWLORIS_CONNECTION_THRESHOLD):
            ends = (f"203.0.113.{host + 1}", 40000 + i, "192.168.1.80", 80)
            back = (ends[2], ends[3], ends[0], ends[1])
            packets += [
                _packet(0, *ends, flags="S", length=54), _packet(0.01, *back, flags="SA", length=54),
                _packet(0.02, *ends, flags="A", length=54), _packet(0.03, *ends, flags="PA", length=74),
                _packet(900, *ends, flags="PA", length=60),
            ]
    packets.sort(key=lambda packet: packet.epoch_time)
    calls = []
    original = tcp_dos._find_idle
    monkeypatch.setattr(tcp_dos, "_find_idle", lambda *args: calls.append(1) or original(*args))
    assert len(_found(packets, "SEC-SLOWLORIS-001")) == 3
    assert len(calls) == 1


# --- B-15 ---

_FIELDS = [field for field in DNS.fields_desc if isinstance(field, PacketListField)]


def _records(count: int) -> bytes:
    return struct.pack("!HHHHHH", 7, 0x8180, 1, count + 1, 0, 0) + b"\1a\0\0\1\0\1" + (
        b"\xc0\x0c\0\x10\0\1\0\0\0\1\0\2\1a" * count + b"\xc0"
    )


def test_quick_records_never_disagree_with_scapy(monkeypatch):
    rng = random.Random(2028)
    frames = [_dns_frame(rng) for _ in range(1500)]
    quick = [repr(_parse(frame, _ScapyOnly())) for frame in frames]
    for field in _FIELDS:
        monkeypatch.setattr(field, "cls", field.cls.__wrapped__)
    for frame, seen in zip(frames, quick, strict=True):
        assert seen == repr(_parse(frame, _ScapyOnly())), frame.hex()


def test_sound_records_before_a_broken_one_are_not_dissected_by_scapy(monkeypatch):
    calls = []
    answers = next(field for field in _FIELDS if field.name == "an")
    assert answers.cls.__wrapped__ is not None
    monkeypatch.setattr("scapy.layers.dns.DNSRR.do_dissect", lambda *_args: calls.append(1))
    packet = DNS(_records(60))
    assert read_dns_query(packet) == ("a", "A")
    assert read_dns_answers(packet) == ()
    assert len(calls) <= 1


# --- B-16 ---


def _gzip(tmp_path, records: bytes):
    path = tmp_path / "bomba.pcap"
    path.write_bytes(gzip.compress(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + records, 9))
    return path


def test_number_of_records_in_a_small_gzip_is_bounded_and_said(tmp_path, monkeypatch):
    monkeypatch.setattr(capture_stream, "_FREE_READS", 2000)
    parser = PCAPParser(_gzip(tmp_path, struct.pack("<IIII", 1_700_000_000, 0, 0, 0) * 50_000))
    assert 900 < len(parser.parse()) < 1100
    assert len(parser.capture_notes) == 1
    assert "aşırı çok kayda" in parser.capture_notes[0]


def test_ordinary_gzip_is_read_to_the_end(tmp_path):
    rng = random.Random(1)
    records = b"".join(struct.pack("<IIII", 1_700_000_000, i, 60, 60) + rng.randbytes(60) for i in range(3000))
    parser = PCAPParser(_gzip(tmp_path, records))
    assert len(parser.parse()) == 3000
    assert not any("Sıkıştırılmış" in note for note in parser.capture_notes)


@pytest.mark.parametrize("raw", [b"", b"\x01", b"\x45\0\0\x14", b"\xff" * 13])
@pytest.mark.parametrize("linktype", [0, 1, 101, 113, 9999])
def test_repeated_tiny_records_read_like_the_first(raw, linktype):
    if not raw and linktype == 101:
        pytest.skip("Başlıksız IP kaydında boş paket zaten çözümlenemez ve atlanır")
    from modules.app_layer.reader import AppReader
    from modules.fast_headers import HeaderReader
    parser, results = PCAPParser("x.pcap"), []
    for index in (1, 2):
        metadata = SimpleNamespace(sec=1_700_000_000 + index, usec=0, wirelen=len(raw), caplen=len(raw))
        results.append(parser._parse_record(
            raw, metadata, SimpleNamespace(linktype=linktype), HeaderReader(), index, AppReader()
        ))
        fresh = PCAPParser("x.pcap")
        assert results[-1] == fresh._parse_record(
            raw, metadata, SimpleNamespace(linktype=linktype), HeaderReader(), index, AppReader()
        )


# --- B-18 ---


@contextmanager
def _server(respond):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            with suppress(OSError):
                respond(self)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def _ask(monkeypatch, respond):
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(config, "THREAT_INTEL_REQUEST_TIMEOUT_SECONDS", 0.4)
    monkeypatch.setattr(config, "THREAT_INTEL_TOTAL_TIMEOUT_SECONDS", 1.5)
    with _server(respond) as url, build_default_session() as session:
        monkeypatch.setattr(config, "ABUSEIPDB_BASE_URL", url)
        started = time.perf_counter()
        result = AbuseIPDBProvider(session, "sahte").query("8.8.8.8")
        return result, time.perf_counter() - started


def _drip(write):
    for _ in range(50):
        write()
        time.sleep(0.1)


def test_dripping_body_is_given_up(monkeypatch):
    def respond(handler):
        handler.send_response(200)
        handler.send_header("Content-Length", "100000")
        handler.end_headers()
        _drip(lambda: handler.wfile.write(b" "))

    result, elapsed = _ask(monkeypatch, respond)
    assert result.provider_error_code is ProviderErrorCode.TIMEOUT
    assert result.is_malicious is None
    assert elapsed < 1.4


def test_dripping_headers_are_given_up(monkeypatch):
    def respond(handler):
        handler.wfile.write(b"HTTP/1.1 200 OK\r\nX: ")
        _drip(lambda: handler.wfile.write(b"a"))

    result, elapsed = _ask(monkeypatch, respond)
    assert result.provider_error_code is ProviderErrorCode.TIMEOUT
    assert elapsed < 2.5


@pytest.mark.parametrize("compress", [False, True])
def test_huge_body_is_given_up(monkeypatch, compress):
    monkeypatch.setattr(config, "THREAT_INTEL_MAX_RESPONSE_BYTES", 100_000)
    body = b" " * 5_000_000
    body = gzip.compress(body) if compress else body

    def respond(handler):
        handler.send_response(200)
        if compress:
            handler.send_header("Content-Encoding", "gzip")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    result, _elapsed = _ask(monkeypatch, respond)
    assert result.provider_error_code is ProviderErrorCode.REQUEST_ERROR


@pytest.mark.parametrize("compress", [False, True])
def test_slow_but_moving_answer_is_read(monkeypatch, compress):
    body = b'{"data": {"abuseConfidenceScore": 90, "reports": []}}' + b" " * 60_000
    body = gzip.compress(body, 0) if compress else body

    def respond(handler):
        handler.send_response(200)
        if compress:
            handler.send_header("Content-Encoding", "gzip")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        for at in range(0, len(body), 8192):
            handler.wfile.write(body[at:at + 8192])
            time.sleep(0.08)

    result, _elapsed = _ask(monkeypatch, respond)
    assert (result.raw_score, result.is_malicious, result.provider_error_code) == (90, True, None)


def test_error_answer_and_refused_connection_keep_their_codes(monkeypatch):
    def respond(handler):
        handler.send_response(403)
        handler.send_header("Content-Length", "29")
        handler.end_headers()
        handler.wfile.write(b'{"errors":[{"detail":"yok"}]}')

    result, _elapsed = _ask(monkeypatch, respond)
    assert result.provider_error_code is ProviderErrorCode.HTTP_ERROR
    assert result.provider_error_message == "HTTP 403: yok"
    with build_default_session() as session, pytest.raises(requests.exceptions.ConnectionError):
        session.get("http://127.0.0.1:1/", timeout=1)
