# tests/test_executable_download.py
"""Çalıştırılabilir dosya indirme kuralı: SEC-EXE-DOWNLOAD-001."""
import random

import pytest

import config
from modules.app_layer.http import HttpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.10", "93.184.216.34"
MZ = b"MZ\x90\x00\x03\x00\x00\x00"
KNOWN = config.EXE_DOWNLOAD_KNOWN_SOURCES[0]


def _packet(offset, app, src, dst, sport, dport, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": "HTTP", "length": 300, "src_port": sport, "dst_port": dport,
        "tcp_flags": "PA", "app": app,
    }
    return PacketInfo(**(fields | overrides))


def _get(offset=0.0, target="/setup.exe", *, magic=MZ, media="application/octet-stream", status=200, length=5000,
         host="site.com", method="GET", disposition=None, src=CLIENT, dst=SERVER, sport=40000, **overrides):
    request = HttpMessage(False, method=method, target=target, host=host)
    response = HttpMessage(
        True, status=status, content_type=media, content_length=length, body_magic=magic,
        disposition_filename=disposition,
    )
    return [
        _packet(offset, request, src, dst, sport, 80, **overrides),
        _packet(offset + 0.1, response, dst, src, 80, sport, **overrides),
    ]


def _dns(name, ip=SERVER) -> PacketInfo:
    return _packet(
        -5, None, "192.168.1.1", CLIENT, 53, 50000, transport_protocol="UDP", tcp_flags=None,
        application_protocol="DNS", dns_answers=((ip, name),), dns_query_name=name, dns_is_response=True,
    )


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-EXE-DOWNLOAD-001"]


def _severities(packets) -> list[ThreatSeverity]:
    return [f.severity for f in _findings(packets)]


@pytest.mark.parametrize("magic", [MZ, b"\x7fELF\x02\x01\x01\x00", b"\xcf\xfa\xed\xfe\x07\x00\x00\x01"])
def test_signature_is_enough_whatever_the_name(magic):
    assert _severities(_get(target="/gate.php", media="text/html", magic=magic)) == [ThreatSeverity.MEDIUM]


@pytest.mark.parametrize("magic", [
    b"PK\x03\x04\x14\x00\x00\x00", b"<!DOCTYP", b"MZ is te", b"\x1f\x8b\x08\x00\x00\x00\x00\x00",
])
def test_other_content_is_silent_even_if_named_exe(magic):
    assert _findings(_get(magic=magic)) == []


@pytest.mark.parametrize("status", [302, 403, 404])
def test_error_answers_are_silent(status):
    assert _findings(_get(status=status)) == []


def test_evidence_is_complete():
    packets = [
        *_get(target="/a/setup.exe?id=7"), *_get(5, "/b", disposition="tool.exe", length=9000),
        *_get(9, "/x", magic=b"\x7fELF\x02\x01\x01\x00", length=None),
    ]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (SERVER, CLIENT, T0)
    assert finding.evidence == {
        "download_count": 3, "file_kinds": ["Linux (ELF)", "Windows (MZ)"],
        "sampled_file_names": ["setup.exe", "tool.exe", "x"], "requested_hosts": ["site.com"],
        "distinct_host_count": 1, "sampled_ports": [80], "largest_reply_bytes": 9000,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + 9,
    }
    assert "anlaşılamaz" in finding.description


def test_header_sent_without_body_falls_back_to_the_declaration():
    assert _severities(_get(magic=b"")) == [ThreatSeverity.LOW]
    assert _severities(_get(target="/x", magic=b"", media="application/x-msdownload")) == [ThreatSeverity.LOW]
    assert _findings(_get(magic=b"", media="text/html")) == []
    assert _findings(_get(target="/x.zip", magic=b"")) == []
    assert _findings(_get(magic=b"", method="HEAD")) == []
    assert _findings(_get(magic=b"", length=0)) == []


def test_known_update_service_is_only_information():
    packets = _get(host=f"au.{KNOWN}")

    assert _severities([_dns(f"au.{KNOWN}"), *packets]) == [ThreatSeverity.INFO]
    assert _severities(packets) == [ThreatSeverity.LOW]


def test_forged_host_header_does_not_lower_the_severity_when_dns_disagrees():
    assert _severities([_dns("kotu.example.org"), *_get(host=KNOWN)]) == [ThreatSeverity.MEDIUM]
    assert _severities([_dns(KNOWN), _dns("kotu.example.org"), *_get(host=KNOWN)]) == [ThreatSeverity.MEDIUM]
    assert _severities([_dns(f"sahte{KNOWN}"), *_get()]) == [ThreatSeverity.MEDIUM]


def test_internal_distribution_server_is_low():
    assert _severities(_get(dst="192.168.1.5")) == [ThreatSeverity.LOW]


def test_visitors_of_own_download_server_are_one_finding():
    packets = [p for i in range(50) for p in _get(i, src=f"93.184.216.{i + 1}", dst="192.168.1.5")]

    [finding] = _findings(packets)

    assert (finding.source, finding.destination) == ("192.168.1.5", None)
    assert finding.evidence["distinct_host_count"] == 50


def test_answer_without_request_still_names_the_right_sides():
    """Kayıt indirmenin ortasında başlamış: istek yok, yön yanıttan bellidir."""
    [finding] = _findings(_get()[1:])

    assert (finding.source, finding.destination) == (SERVER, CLIENT)
    assert finding.evidence["sampled_file_names"] == []


def test_retransmitted_answer_is_counted_once():
    request, response = _get()
    [finding] = _findings([request, response, _packet(1, response.app, SERVER, CLIENT, 80, 40000)])

    assert finding.evidence["download_count"] == 1


def test_packets_without_time_are_ignored():
    assert _findings(_get(epoch_time=0.0)) == []


def test_ipv6():
    [finding] = _findings(_get(src="2a00:1450:1::5", dst="2a00:1450:2::1"))

    assert (finding.source, finding.destination) == ("2a00:1450:2::1", "2a00:1450:1::5")
