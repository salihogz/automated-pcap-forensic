# tests/test_path_traversal.py
"""Dizin atlama ve hassas dosya isteği: SEC-TRAVERSAL-001."""
import pytest

import config
from modules.app_layer.http import read_http
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.risk import compute_risk_summary
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
ATTACKER, SERVER = "203.0.113.5", "192.168.1.80"


def _packet(payload: bytes, offset=0.0, *, src=ATTACKER, dst=SERVER, sport=40000, dport=80, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": "HTTP", "length": len(payload) + 54, "src_port": sport, "dst_port": dport,
        "tcp_flags": "PA", "app": read_http(payload),
    }
    return PacketInfo(**(fields | overrides))


def _get(target: str, offset=0.0, *, agent="Mozilla/5.0 (X11; Linux x86_64)", **kwargs) -> PacketInfo:
    return _packet(f"GET {target} HTTP/1.1\r\nHost: a.test\r\nUser-Agent: {agent}\r\n\r\n".encode(), offset, **kwargs)


def _post(body: str, offset=0.0, *, target="/form", **kwargs) -> PacketInfo:
    return _packet(f"POST {target} HTTP/1.1\r\nHost: a.test\r\n\r\n{body}".encode(), offset, **kwargs)


def _reply(status: int, offset: float, *, src=ATTACKER, dst=SERVER, sport=40000) -> PacketInfo:
    """`src` isteği gönderen istemcidir; yanıt ona gider."""
    return _packet(f"HTTP/1.1 {status} X\r\n\r\n".encode(), offset, src=dst, dst=src, sport=80, dport=sport)


ATTEMPT = "/v?page=../../etc/passwd"
WITH_FILE, CLIMB = "Dizin atlamayla hassas dosya", "Dizin atlama"
LOCAL, PROBE = "Yerel dosya okuma", "Hassas dosya yoklaması"


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-TRAVERSAL-001"]


@pytest.mark.parametrize(("target", "technique"), [
    (ATTEMPT, WITH_FILE),
    ("/v?page=..%2F..%2Fetc%2Fpasswd", WITH_FILE),
    ("/v?page=..%252F..%252Fetc%252Fpasswd%2500.png", WITH_FILE),
    ("/v?page=....//....//etc/passwd", WITH_FILE),
    ("/v?f=..\\..\\windows\\win.ini", WITH_FILE),
    ("/cgi-bin/../../../../etc/passwd", WITH_FILE),
    ("/app/..;/WEB-INF/web.xml", WITH_FILE),
    ("/scripts/..%c0%af../winnt/", "Geçersiz UTF-8 ile dizin atlama"),
    ("/v?page=/etc/passwd", LOCAL),
    ("/v?page=php://filter/convert.base64-encode/resource=index", LOCAL),
])
def test_traversal_structures(target, technique):
    [finding] = _findings([_get(target)])

    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence["attack_techniques"] == [technique]


@pytest.mark.parametrize("target", [
    "/a/../img/x.png", "/f?path=../images/x.png", "/s?q=etc/passwd+nedir", "/s?q=bekle...", "/v?file=/docs/a.pdf",
    "/.well-known/security.txt", "/s?q=%C0%AE", "/wp-config.php", "/environment", "/v?from=1..5",
])
def test_ordinary_requests_are_silent(target):
    assert _findings([_get(target), _reply(200, 1)]) == []


def test_source_code_in_body_is_silent():
    assert _findings([_post('{"code": "import x from \'../../../../lib/x\'"}'), _reply(200, 1)]) == []


def test_climb_depth_is_inclusive():
    """Hassas dosya görülmeyen tırmanış ancak yeterince derinse ve yalnız LOW olarak bildirilir."""
    depth = config.TRAVERSAL_MIN_DEPTH

    assert _findings([_get("/f?path=" + "../" * (depth - 1) + "a.css")]) == []
    [finding] = _findings([_get("/f?path=" + "../" * depth + "a.css"), _reply(200, 1)])
    assert finding.severity is ThreatSeverity.LOW
    assert finding.evidence["attack_techniques"] == [CLIMB]


def test_search_for_a_file_name_is_low():
    [finding] = _findings([_get("/s?q=/etc/passwd"), _reply(200, 1)])

    assert finding.severity is ThreatSeverity.LOW


def test_article_is_low():
    [finding] = _findings([_post("text=" + "yazı " * config.WEB_PROSE_WORD_COUNT + "../../etc/passwd"), _reply(200, 1)])

    assert finding.severity is ThreatSeverity.LOW


@pytest.mark.parametrize(("status", "severity"), [
    (200, ThreatSeverity.HIGH), (403, ThreatSeverity.MEDIUM), (500, ThreatSeverity.MEDIUM),
])
def test_severity_follows_the_reply(status, severity):
    assert _findings([_get(ATTEMPT), _reply(status, 1)])[0].severity is severity


def _probes(count: int) -> list[PacketInfo]:
    paths = ["/.env", "/.git/config", "/backup.sql", "/.aws/credentials", "/.svn/entries", "/.htpasswd"]
    packets = []
    for i, path in enumerate(paths[:count]):
        packets += [_get(path, i * 2), _reply(404, i * 2 + 1)]
    return packets


def test_rejected_probe_threshold_is_inclusive():
    threshold = config.SENSITIVE_PROBE_THRESHOLD

    assert [f.severity for f in _findings(_probes(threshold - 1))] == [ThreatSeverity.INFO]
    [finding] = _findings(_probes(threshold))
    assert finding.severity is ThreatSeverity.LOW
    assert finding.evidence["request_count"] == threshold


def test_repeated_probe_of_one_file_is_only_background():
    packets = []
    for i in range(config.SENSITIVE_PROBE_THRESHOLD * 2):
        packets += [_get("/.env", i * 2), _reply(404, i * 2 + 1)]

    [finding] = _findings(packets)
    assert (finding.severity, finding.source, finding.destination) == (ThreatSeverity.INFO, ATTACKER, SERVER)


def test_scattered_probes_become_one_info_finding():
    """190 kaynağın birer `.env` isteği hiç yazılmıyordu (2. denetim T3); her biri ayrı satır da olmamalı."""
    packets = []
    for i in range(30):
        source = f"198.51.100.{i + 1}"
        packets += [_get("/.env", i * 2, src=source), _reply(404, i * 2 + 1, src=source)]
    packets += [_get("/.git/config", 100, src="198.51.100.200", dst="192.168.1.81")]  # yanıtı görülmeyen

    [finding] = _findings(packets)

    assert (finding.severity, finding.source, finding.destination) == (ThreatSeverity.INFO, "VARIOUS", None)
    assert finding.evidence["request_count"] == finding.evidence["distinct_source_count"] == 31
    assert len(finding.evidence["sampled_sources"]) == 10
    assert finding.evidence["success_status_count"] == 0
    assert (finding.timestamp, finding.evidence["last_seen_epoch"]) == (T0, T0 + 100)
    assert compute_risk_summary([finding]).risk_level == "TEMİZ"


def test_background_probes_do_not_absorb_a_real_scan():
    packets = [*_probes(config.SENSITIVE_PROBE_THRESHOLD), _get("/.env", 50, src="198.51.100.1")]

    assert [(f.severity, f.source) for f in _findings(packets)] == [
        (ThreatSeverity.LOW, ATTACKER), (ThreatSeverity.INFO, "198.51.100.1"),
    ]


def test_single_answered_probe_is_reported():
    [finding] = _findings([_get("/app/.env"), _reply(200, 1)])

    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence["attack_techniques"] == [PROBE]


def test_evidence_is_complete():
    """Tırmanış, yanıt alan yoklama ve sayılmayan reddedilmiş tek yoklama birlikte."""
    packets = [
        _get(ATTEMPT), _reply(404, 1), _get("/.env", 2), _reply(200, 3),
        _get("/.git/config", 4), _reply(404, 5), _get("/temiz", 6), _reply(200, 7),
    ]

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (ATTACKER, SERVER, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "request_count": 2, "success_status_count": 1, "response_statuses": ["200 (1 kez)", "404 (1 kez)"],
        "attack_techniques": [WITH_FILE, PROBE], "web_hosts": ["a.test"],
        "sampled_requests": ["GET /v [sorgu] ../../etc/passwd", "GET /.env [yol] /.env"],
        "first_seen_epoch": T0, "last_seen_epoch": T0 + 2,
    }
    assert "kanıtlamaz" in finding.description


def test_one_finding_per_pair():
    packets = [_get(ATTEMPT, i, sport=40000 + i) for i in range(50)]
    packets.append(_get(ATTEMPT, 60, dst="192.168.1.81"))

    assert [f.destination for f in _findings(packets)] == [SERVER, "192.168.1.81"]


def test_reply_and_untimed_packets_are_ignored():
    assert _findings([_reply(200, 1)]) == []
    assert _findings([_get(ATTEMPT, epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings([_get(ATTEMPT, src="2001:db8::5", dst="2001:db8::80")])

    assert finding.source == "2001:db8::5"
