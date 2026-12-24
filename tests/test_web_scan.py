# tests/test_web_scan.py
"""Web dizin taraması kuralı: SEC-WEB-SCAN-001."""
import random

import pytest

import config
from modules.app_layer.http import HttpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
SCANNER, SERVER = "192.168.1.10", "93.184.216.34"
THRESHOLD, WINDOW = config.WEB_SCAN_PATH_THRESHOLD, config.WEB_SCAN_TIME_WINDOW_SECONDS
STEP = WINDOW / (THRESHOLD * 4)


def _packet(offset, app, src, dst, sport, dport, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": "HTTP", "length": 300, "src_port": sport, "dst_port": dport,
        "tcp_flags": "PA", "app": app,
    }
    return PacketInfo(**(fields | overrides))


def _visit(offset, path, status=404, *, src=SCANNER, dst=SERVER, sport=40000, **overrides) -> list[PacketInfo]:
    return [
        _packet(offset, HttpMessage(False, method="GET", target=path), src, dst, sport, 80, **overrides),
        _packet(offset + 0.001, HttpMessage(True, status=status), dst, src, 80, sport, **overrides),
    ]


def _scan(count=THRESHOLD, *, start=0.0, step=STEP, prefix="/p", **options) -> list[PacketInfo]:
    return [packet for i in range(count) for packet in _visit(start + i * step, f"{prefix}{i}", **options)]


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-WEB-SCAN-001"]


def test_threshold_is_inclusive():
    assert _findings(_scan(THRESHOLD - 1)) == []
    assert len(_findings(_scan(THRESHOLD))) == 1


def test_window_end_is_exclusive():
    packets = _scan(THRESHOLD - 1)

    assert _findings([*packets, *_visit(WINDOW, "/son")]) == []
    assert len(_findings([*packets, *_visit(WINDOW - 0.5, "/son")])) == 1


def test_evidence_is_complete():
    packets = [*_visit(-1, "/", 200), *_scan(), *_visit(THRESHOLD * STEP, "/p0?x=1", 403)]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (SCANNER, SERVER, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "distinct_path_count": THRESHOLD, "missing_path_count": THRESHOLD, "request_count": THRESHOLD + 1,
        "target_port": 80, "time_window_seconds": WINDOW,
        "status_codes": [f"404: {THRESHOLD}", "403: 1"],
        "first_seen_epoch": T0, "last_seen_epoch": T0 + THRESHOLD * STEP,
        "sampled_paths": [f"/p{i}" for i in range(10)],
    }


def test_one_missing_file_requested_repeatedly_is_silent():
    packets = [p for i in range(THRESHOLD * 3) for p in _visit(i * STEP, f"/favicon.ico?v={i}")]

    assert _findings(packets) == []


@pytest.mark.parametrize("status", [200, 301, 401, 500])
def test_other_answers_are_not_missing_pages(status):
    assert _findings(_scan(THRESHOLD * 2, status=status)) == []


def test_crawler_with_few_dead_links_is_silent():
    """Ölü bağlantılar eşiği aşıyor ama sayfaların çoğu var."""
    count = int(THRESHOLD / config.WEB_SCAN_MIN_MISSING_RATIO) * 2
    step = WINDOW / (count * 4)
    packets = _scan(THRESHOLD, step=step * 3, prefix="/olu")
    packets += _scan(count, step=step, prefix="/var", status=200, sport=40001)

    assert _findings(packets) == []


def test_busy_normal_period_does_not_hide_the_scan_after_it():
    """Gezinme eşiği aşıp oranı tutturamıyor; tarama aynı pencerenin sonunda başlıyor."""
    normal_count = THRESHOLD * 10
    packets = _scan(normal_count, step=WINDOW / 2 / normal_count, prefix="/var", status=200, sport=40001)
    packets += _scan(THRESHOLD, step=WINDOW / 2 / THRESHOLD, prefix="/olu", sport=40002)
    start = WINDOW * 0.9

    [finding] = _findings([*packets, *_scan(start=start, step=WINDOW * 0.65 / (THRESHOLD - 1))])

    assert finding.timestamp == T0 + start
    assert finding.evidence["missing_path_count"] == THRESHOLD


def test_long_scan_is_one_finding_and_a_later_one_is_another():
    first, second = _findings([*_scan(THRESHOLD * 20), *_scan(start=WINDOW * 20)])

    assert first.evidence["missing_path_count"] == THRESHOLD * 20
    assert second.evidence["missing_path_count"] == THRESHOLD


def test_clients_are_counted_separately():
    """Ziyaretçilerin her biri birkaç ölü bağlantıya rastlamış."""
    packets = [p for i in range(THRESHOLD * 2) for p in _visit(i * STEP, f"/p{i}", src=f"192.168.1.{i + 1}")]

    assert _findings(packets) == []


def test_answers_alone_accuse_nobody():
    """Yalnız sunucu yönü yakalanmışsa yollar bilinmez; sunucu da tarayıcı sanılmaz."""
    assert _findings([p for p in _scan(THRESHOLD * 2) if p.app.is_response]) == []


def test_packets_without_time_are_ignored():
    assert _findings(_scan(THRESHOLD * 2, epoch_time=0.0)) == []


def test_ipv6():
    [finding] = _findings(_scan(src="2a00:1450:1::5", dst="2a00:1450:2::1"))

    assert (finding.source, finding.destination) == ("2a00:1450:1::5", "2a00:1450:2::1")
