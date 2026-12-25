# tests/test_web_logins.py
"""Web girişinde parola denemesi kuralı: SEC-WEB-LOGIN-001."""
import random
from dataclasses import replace

import pytest

import config
from modules.app_layer.http import HttpMessage, read_http
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.risk import event_key
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
ATTACKER, SERVER = "93.184.216.34", "192.168.1.5"
THRESHOLD, WINDOW = config.WEB_LOGIN_ATTEMPT_THRESHOLD, config.WEB_LOGIN_TIME_WINDOW_SECONDS
FORM = HttpMessage(False, method="POST", target="/login", body_start="user=a&password=***", has_credentials=True)
BASIC = HttpMessage(False, method="GET", target="/admin", has_credentials=True)


def _packet(offset, app, src, dst, sport, dport, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": "HTTP", "length": 300, "src_port": sport, "dst_port": dport,
        "tcp_flags": "PA", "app": app,
    }
    return PacketInfo(**(fields | overrides))


def _try(offset, request=FORM, status=200, *, src=ATTACKER, dst=SERVER, sport=40000, media=None, **overrides):
    return [
        _packet(offset, request, src, dst, sport, 80, **overrides),
        _packet(offset + 0.001, HttpMessage(True, status=status, content_type=media), dst, src, 80, sport, **overrides),
    ]


def _tries(count=THRESHOLD, *, start=0.0, step=1.0, **options) -> list[PacketInfo]:
    return [packet for i in range(count) for packet in _try(start + i * step, **options)]


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-WEB-LOGIN-001"]


def test_threshold_is_inclusive():
    assert _findings(_tries(THRESHOLD - 1)) == []
    assert len(_findings(_tries(THRESHOLD))) == 1


def test_window_end_is_exclusive():
    packets = _tries(THRESHOLD - 1)

    assert _findings([*packets, *_try(WINDOW)]) == []
    assert len(_findings([*packets, *_try(WINDOW - 0.5)])) == 1


def test_evidence_is_complete():
    packets = [*_tries(), *_try(THRESHOLD, status=302)]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (ATTACKER, SERVER, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "attempt_count": THRESHOLD + 1, "target_port": 80, "login_path": "/login",
        "time_window_seconds": WINDOW, "status_codes": [f"200: {THRESHOLD}", "302: 1"],
        "first_seen_epoch": T0, "last_seen_epoch": T0 + THRESHOLD,
    }
    assert "söylenemez" in finding.description


def test_real_requests_do_not_leak_the_password_or_user_name():
    """Okuyucunun maskesiyle kuralın beklediği işaret birlikte sınanır."""
    packets = []
    for i in range(THRESHOLD):
        raw = f"GET /giris?kullanici=ahmet&password=gizli{i} HTTP/1.1\r\nHost: a\r\n\r\n".encode()
        packets += _try(i, read_http(raw))

    [finding] = _findings(packets)

    assert finding.evidence["login_path"] == "/giris"
    assert "gizli" not in str(finding) and "ahmet" not in str(finding)


def test_rejected_authorization_header_is_counted():
    assert len(_findings(_tries(request=BASIC, status=401))) == 1


@pytest.mark.parametrize("status", [200, 304, 403, 404])
def test_accepted_authorization_header_is_silent(status):
    """Basic kimlik doğrulamalı sayfayı sürekli yenileyen izleme aracı."""
    assert _findings(_tries(THRESHOLD * 3, request=BASIC, status=status)) == []


def test_ntlm_handshakes_are_silent():
    """Her başarılı girişin ilk adımı 401 alır."""
    packets = []
    for i in range(THRESHOLD * 2):
        packets += [*_try(i, BASIC, 401, sport=40000 + i), *_try(i + 0.1, BASIC, 200, sport=40000 + i)]

    assert _findings(packets) == []


def test_final_success_does_not_hide_the_attempts_before_it():
    packets = [*_tries(THRESHOLD + 1, request=BASIC, status=401), *_try(THRESHOLD + 1, BASIC, 200)]

    [finding] = _findings(packets)

    assert finding.evidence["attempt_count"] == THRESHOLD


def test_tokens_are_not_passwords():
    token = HttpMessage(
        False, method="POST", target="/api/olay", body_start='{"freq": 5, "csrf_token": "***"}', has_credentials=True
    )

    assert _findings(_tries(THRESHOLD * 2, request=token)) == []


def test_camera_viewer_is_silent():
    camera = HttpMessage(False, method="GET", target="/snap.cgi?user=a&pwd=***", has_credentials=True)

    assert _findings(_tries(THRESHOLD * 2, request=camera, media="image/jpeg")) == []
    assert len(_findings(_tries(request=camera, media="text/html"))) == 1


def test_different_pages_and_clients_are_not_added_up():
    pages = [p for i in range(THRESHOLD * 2) for p in _try(
        i, HttpMessage(False, method="POST", target=f"/p{i}", body_start="password=***", has_credentials=True)
    )]
    clients = [p for i in range(THRESHOLD * 2) for p in _try(i, src=f"93.184.216.{i + 1}")]

    assert _findings(pages) == []
    assert _findings(clients) == []


def test_long_attack_is_one_finding_and_a_later_one_is_another():
    first, second = _findings([*_tries(THRESHOLD * 10), *_tries(start=THRESHOLD * 10 + WINDOW * 2)])

    assert (first.evidence["attempt_count"], second.evidence["attempt_count"]) == (THRESHOLD * 10, THRESHOLD)


def test_answers_alone_accuse_nobody():
    assert _findings([p for p in _tries(THRESHOLD * 2) if p.app.is_response]) == []


def test_packets_without_time_are_ignored():
    assert _findings(_tries(THRESHOLD * 2, epoch_time=0.0)) == []


def test_ipv6():
    [finding] = _findings(_tries(src="2a00:1450:1::5", dst="2a00:1450:2::1"))

    assert (finding.source, finding.destination) == ("2a00:1450:1::5", "2a00:1450:2::1")


def test_different_login_pages_stay_separate_events_in_the_report():
    """Rapor aynı kaynak ve hedefin bulgularını birleştirir; ikinci giriş sayfasının yolu kaybolmamalı."""
    [finding] = _findings(_tries())
    other = replace(finding, evidence=finding.evidence | {"login_path": "/yonetim"})

    assert event_key(finding) != event_key(other)
