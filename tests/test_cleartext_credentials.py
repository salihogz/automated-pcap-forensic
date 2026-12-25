# tests/test_cleartext_credentials.py
"""Şifresiz giriş bilgisi kuralı: SEC-CLEARTEXT-CRED-001."""
import logging
import random

import pytest

from modules.app_layer.http import HttpMessage, read_http
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.10", "93.184.216.34"
LONE = "adresteki parola adlı alan (kullanıcı alanı yok)"
HEADER, ADDRESS, BODY = "Authorization başlığı", "adresteki parola alanı", "gövdedeki parola alanı"


def _raw(line="GET / HTTP/1.1", headers="", body="") -> bytes:
    return f"{line}\r\nHost: site.com\r\n{headers}\r\n{body}".encode()


FORM = _raw("POST /giris HTTP/1.1", body="user=ahmet&password=Gizli99")
BASIC = _raw(headers="Authorization: Basic YWhtZXQ6R2l6bGk5OQ==\r\n")


def _ask(offset, raw, src=CLIENT, dst=SERVER, dport=80, **overrides) -> PacketInfo:
    """İstek gerçek okuyucudan geçer: kural okuyucunun maskeleme biçimine bağlıdır."""
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": "HTTP", "length": 300, "src_port": 40000, "dst_port": dport, "tcp_flags": "PA",
        "app": read_http(raw) if raw else None,
    }
    return PacketInfo(**(fields | overrides))


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-CLEARTEXT-CRED-001"]


@pytest.mark.parametrize(("raw", "place", "severity"), [
    (FORM, BODY, ThreatSeverity.MEDIUM),
    (_raw("GET /giris?user=ahmet&pwd=Gizli99 HTTP/1.1"), ADDRESS, ThreatSeverity.MEDIUM),
    (_raw("POST /api HTTP/1.1", body='{"user": "ahmet", "password": "Gizli99"}'), BODY, ThreatSeverity.MEDIUM),
    (_raw("POST /giris HTTP/1.1", body="kullanici=ahmet&sifre=Gizli99"), BODY, ThreatSeverity.MEDIUM),
    (BASIC, HEADER, ThreatSeverity.LOW),
    (_raw("GET /kvcollect?BossId=3721&Pwd=1234 HTTP/1.1"), LONE, ThreatSeverity.LOW),
    (_raw("GET /kvcollect?uid=77&Pwd=1234 HTTP/1.1"), LONE, ThreatSeverity.LOW),
    (_raw("GET /giris?user=ahmet&pw=Gizli99&renk=1 HTTP/1.1"), ADDRESS, ThreatSeverity.MEDIUM),
])
def test_places(raw, place, severity):
    [finding] = _findings([_ask(0, raw)])

    assert (finding.evidence["credential_places"], finding.severity) == ([place], severity)


@pytest.mark.parametrize("raw", [
    _raw(),
    _raw(headers="Cookie: oturum=abc\r\n"),
    _raw("POST /giris HTTP/1.1", body="user=ahmet&password="),
    _raw("POST /olay HTTP/1.1", body="csrf_token=abc123&renk=mavi"),
    _raw("GET /harita?api_key=abc123 HTTP/1.1"),
    # Ölçülen yanlış alarmlar: sayfa genişliği ve reklam sayacı.
    _raw("GET /ab?sw=1920&sh=1080&pw=1903&ph=4000 HTTP/1.1"),
    _raw("GET /csi?count_of_passback=3&v=2 HTTP/1.1"),
])
def test_requests_without_a_password_are_silent(raw):
    assert _findings([_ask(0, raw)]) == []


def test_secrets_never_reach_the_finding_or_the_log(caplog):
    path = _raw("GET /ahmet/giris?user=ahmet&password=Gizli99 HTTP/1.1", headers="Referer: http://ahmet/\r\n")

    with caplog.at_level(logging.DEBUG):
        findings = _findings([_ask(0, FORM), _ask(1, BASIC), _ask(2, path)])

    assert len(findings) == 1
    for secret in ("Gizli99", "ahmet", "YWhtZXQ6", "site.com"):
        assert secret not in str(findings[0].to_dict())
        assert secret not in caplog.text


def test_evidence_is_complete():
    packets = [
        _ask(0, FORM, id=11), _ask(5, BASIC, src="192.168.1.11", id=12), _ask(9, FORM, id=13), _ask(3, _raw(), id=14),
    ]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == ("VARIOUS", SERVER, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "request_count": 3, "distinct_source_count": 2, "distinct_host_count": 1,
        "target_port": 80, "credential_places": [HEADER, BODY],
        "sampled_packet_ids": [11, 12, 13], "first_seen_epoch": T0, "last_seen_epoch": T0 + 9,
        "sampled_sources": [CLIENT, "192.168.1.11"],
    }


def test_many_users_of_one_service_are_one_finding():
    packets = [_ask(i, FORM, src=f"192.168.1.{i + 1}") for i in range(100)]

    [finding] = _findings(packets)

    assert finding.evidence["distinct_source_count"] == 100
    assert len(finding.evidence["sampled_sources"]) == len(finding.evidence["sampled_packet_ids"]) == 10


def test_client_sending_to_many_servers_is_one_finding():
    def packets(count):
        return [_ask(i, BASIC, dst=f"93.184.216.{i + 1}") for i in range(count)]

    assert len(_findings(packets(9))) == 9
    [finding] = _findings(packets(10))
    assert (finding.source, finding.destination) == (CLIENT, None)
    assert finding.evidence["distinct_host_count"] == 10
    assert "target_port" not in finding.evidence


def test_services_are_separate():
    findings = _findings([_ask(0, FORM), _ask(1, FORM, dport=8080), _ask(2, BASIC, dst="93.184.216.35")])

    assert [(f.source, f.destination, f.evidence["target_port"]) for f in findings] == [
        (CLIENT, SERVER, 80), (CLIENT, SERVER, 8080), (CLIENT, "93.184.216.35", 80),
    ]


def test_answer_is_not_a_login():
    answer = HttpMessage(True, status=200, has_credentials=True)

    assert _findings([_ask(0, None, src=SERVER, dst=CLIENT, app=answer)]) == []


def test_packets_without_time_are_ignored():
    assert _findings([_ask(0, FORM, epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings([_ask(0, FORM, src="2a00:1450:1::5", dst="2a00:1450:2::1")])

    assert (finding.source, finding.destination) == ("2a00:1450:1::5", "2a00:1450:2::1")


def test_text_names_the_single_server():
    [finding] = _findings([_ask(0, FORM)])
    assert f"{SERVER} adresindeki web servisine (port 80)" in finding.description
