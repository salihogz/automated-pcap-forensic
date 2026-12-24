# tests/test_file_mismatch.py
"""Türü gizlenmiş program kuralı: SEC-FILE-MISMATCH-001."""
import random

import pytest

from modules.app_layer.http import HttpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.10", "93.184.216.34"
MZ, ELF = b"MZ\x90\x00\x03\x00\x00\x00", b"\x7fELF\x02\x01\x01\x00"
JPEG, PNG = b"\xff\xd8\xff\xe0\x00\x10JF", b"\x89PNG\r\n\x1a\n"
HIGH, MEDIUM = ThreatSeverity.HIGH, ThreatSeverity.MEDIUM


def _packet(offset, app, src, dst, sport, dport, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": "HTTP", "length": 300, "src_port": sport, "dst_port": dport,
        "tcp_flags": "PA", "app": app,
    }
    return PacketInfo(**(fields | overrides))


def _get(offset=0.0, target="/logo.png", media="image/png", magic=MZ, *, status=200, disposition=None,
         src=CLIENT, dst=SERVER, sport=40000, **overrides) -> list[PacketInfo]:
    response = HttpMessage(
        True, status=status, content_type=media, body_magic=magic, disposition_filename=disposition
    )
    return [
        _packet(offset, HttpMessage(False, method="GET", target=target), src, dst, sport, 80, **overrides),
        _packet(offset + 0.1, response, dst, src, 80, sport, **overrides),
    ]


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-FILE-MISMATCH-001"]


@pytest.mark.parametrize(("target", "media", "magic", "severity"), [
    ("/logo.png", "image/png", MZ, HIGH),
    ("/get.php", "IMAGE/JPEG; q=1", ELF, HIGH),
    ("/setup.exe", "image/gif", MZ, HIGH),
    ("/foto.jpg", "application/octet-stream", MZ, HIGH),
    ("/foto.jpg", None, MZ, HIGH),
    ("/not.txt", "text/plain", ELF, HIGH),
    ("/gate.php", "text/html", MZ, MEDIUM),
])
def test_disguised_programs(target, media, magic, severity):
    assert [f.severity for f in _findings(_get(target=target, media=media, magic=magic))] == [severity]


@pytest.mark.parametrize(("target", "media", "magic"), [
    ("/setup.exe", "application/octet-stream", MZ),
    ("/setup.exe", "text/plain", MZ),
    ("/busybox", "application/octet-stream", ELF),
    ("/logo.png", "image/png", JPEG),
    ("/setup.exe", "application/x-msdownload", PNG),
    ("/not.txt", "text/plain", b"MZ is te"),
    ("/logo.png", "image/png", b""),
])
def test_honest_or_harmless_files_are_silent(target, media, magic):
    assert _findings(_get(target=target, media=media, magic=magic)) == []


def test_name_given_by_the_server_wins_over_the_address():
    assert _findings(_get(target="/x.jpg", media="text/plain", disposition="setup.exe")) == []
    assert len(_findings(_get(target="/x", media="application/octet-stream", disposition="fatura.pdf"))) == 1


def test_evidence_is_complete():
    packets = [*_get(), *_get(5, "/a/b.jpg?id=3", None, ELF)]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (SERVER, CLIENT, T0)
    assert finding.severity is HIGH
    assert finding.evidence == {
        "download_count": 2, "file_kinds": ["Linux (ELF)", "Windows (MZ)"],
        "declared_types": [".jpg", "image/png"], "sampled_file_names": ["b.jpg", "logo.png"],
        "distinct_host_count": 1, "sampled_ports": [80], "first_seen_epoch": T0, "last_seen_epoch": T0 + 5,
    }


def test_retransmitted_program_is_not_blamed_on_the_next_picture():
    packets = _get(target="/setup.exe", media="application/octet-stream")
    packets.append(_packet(1, HttpMessage(False, method="GET", target="/logo.png"), CLIENT, SERVER, 40000, 80))
    packets.append(_packet(1.1, packets[1].app, SERVER, CLIENT, 80, 40000))

    assert _findings(packets) == []


def test_ambiguous_pairing_never_uses_the_address():
    """Art arda iki istek: hangi yanıtın hangisine ait olduğu bilinmiyor."""
    ask = [
        _packet(i * 0.1, HttpMessage(False, method="GET", target=target), CLIENT, SERVER, 40000, 80)
        for i, target in enumerate(("/logo.png", "/setup.exe"))
    ]
    answer = _get(1, media="application/octet-stream")[1]

    assert _findings([*ask, answer]) == []


@pytest.mark.parametrize("status", [302, 404])
def test_error_answers_are_silent(status):
    assert _findings(_get(status=status)) == []


def test_visitors_of_own_server_are_one_finding():
    packets = [p for i in range(50) for p in _get(i, src=f"93.184.216.{i + 1}", dst="192.168.1.5")]

    [finding] = _findings(packets)

    assert (finding.source, finding.destination) == ("192.168.1.5", None)
    assert finding.evidence["distinct_host_count"] == 50


def test_answer_without_request_uses_the_declared_type():
    [finding] = _findings(_get()[1:])

    assert (finding.source, finding.destination) == (SERVER, CLIENT)


def test_packets_without_time_are_ignored():
    assert _findings(_get(epoch_time=0.0)) == []


def test_ipv6():
    [finding] = _findings(_get(src="2a00:1450:1::5", dst="2a00:1450:2::1"))

    assert (finding.source, finding.destination) == ("2a00:1450:2::1", "2a00:1450:1::5")
