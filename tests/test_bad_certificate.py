# tests/test_bad_certificate.py
"""Sorunlu sunucu sertifikası kuralı: SEC-BAD-CERT-001."""
import config
from modules.app_layer.reader import TlsHandshake
from modules.app_layer.tls import CertificateInfo, ServerHello
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.bad_certificate import detect_bad_certificate
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0                      # 2023-11-14
DAY = 86_400
TOLERANCE = config.BAD_CERT_CLOCK_TOLERANCE_SECONDS
CLIENT, SERVER, PRINTER = "192.168.1.10", "93.184.0.1", "192.168.1.50"


def _certificate(**overrides) -> CertificateInfo:
    fields = {
        "subject_cn": "ornek.com", "issuer_cn": "Ornek CA", "self_signed": False,
        "not_before": int(T0) - 90 * DAY, "not_after": int(T0) + 90 * DAY,
    }
    return CertificateInfo(**(fields | overrides))


EXPIRED = _certificate(not_after=int(T0) - 10 * DAY)
SELF_SIGNED = _certificate(issuer_cn="ornek.com", self_signed=True)


def _packet(certificate, offset=0.0, client=CLIENT, server=SERVER, sport=40000, port=443, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": server, "dst_ip": client, "is_ipv6": ":" in server,
        "network_protocol": "IPv6" if ":" in server else "IPv4", "transport_protocol": "TCP",
        "application_protocol": "TLS", "length": 1400, "src_port": port, "dst_port": sport, "tcp_flags": "PA",
        "app": TlsHandshake(server_hello=ServerHello(negotiated_version="TLS 1.2"), certificate=certificate),
    }
    return PacketInfo(**(fields | overrides))


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-BAD-CERT-001"]


def test_valid_certificate_is_silent():
    assert _findings([_packet(_certificate()), _packet(_certificate(), server=PRINTER)]) == []


def test_tls13_without_certificate_is_silent():
    assert _findings([_packet(None)]) == []


def test_expiry_tolerance_boundary():
    """Tam pay kadar geçmiş sertifika sessiz, bir saniye fazlası bulgudur."""
    assert _findings([_packet(_certificate(not_after=int(T0) - TOLERANCE))]) == []
    assert len(_findings([_packet(_certificate(not_after=int(T0) - TOLERANCE - 1))])) == 1


def test_not_yet_valid_boundary():
    assert _findings([_packet(_certificate(not_before=int(T0) + TOLERANCE))]) == []
    [finding] = _findings([_packet(_certificate(not_before=int(T0) + TOLERANCE + 1))])
    assert "başlıyor" in finding.evidence["sampled_certificates"][0]


def test_validity_uses_capture_time_not_today():
    """2023'te geçerli olan sertifika bugün dolmuş olsa da o gün sorunsuzdu."""
    assert _findings([_packet(_certificate(not_after=int(T0) + DAY))]) == []


def test_evidence_is_complete():
    both = _certificate(issuer_cn="ornek.com", self_signed=True, not_after=int(T0) - 10 * DAY)

    [finding] = _findings([_packet(EXPIRED, 5), _packet(both, 1, port=8443)])

    assert (finding.source, finding.destination, finding.timestamp) == (SERVER, CLIENT, T0 + 1)
    assert finding.severity is ThreatSeverity.LOW
    assert finding.evidence == {
        "connection_count": 2, "distinct_host_count": 1, "invalid_date_count": 2, "self_signed_count": 1,
        "sampled_certificates": [
            f"{SERVER} port 443: ornek.com (yayıncı: Ornek CA) - süresi 2023-11-04 günü dolmuş",
            f"{SERVER} port 8443: ornek.com (yayıncı: ornek.com) - süresi 2023-11-04 günü dolmuş, kendinden imzalı",
        ],
        "first_seen_epoch": T0 + 1, "last_seen_epoch": T0 + 5,
    }


def test_internal_self_signed_device_is_silent():
    assert _findings([_packet(SELF_SIGNED, server=PRINTER)]) == []


def test_internal_expired_certificate_is_info():
    [finding] = _findings([_packet(EXPIRED, server=PRINTER)])

    assert finding.severity is ThreatSeverity.INFO


def test_public_address_of_own_network_is_internal():
    assert _findings([_packet(SELF_SIGNED, client="147.32.84.10", server="147.32.84.20")]) == []
    assert len(_findings([_packet(SELF_SIGNED, client="147.32.84.10", server="147.32.85.20")])) == 1


def test_scanner_with_many_servers_is_one_finding():
    [finding] = _findings([_packet(EXPIRED, i, server=f"93.184.1.{i + 1}") for i in range(40)])

    assert (finding.source, finding.destination) == (CLIENT, None)
    assert finding.evidence["distinct_host_count"] == 40
    assert len(finding.evidence["sampled_certificates"]) == 10


def test_server_with_many_clients_is_one_finding():
    [finding] = _findings([_packet(EXPIRED, i, client=f"192.168.1.{i + 1}") for i in range(40)])

    assert finding.source == SERVER


def test_missing_dates_and_names_do_not_crash():
    bare = CertificateInfo(None, None, True, None, None)

    [finding] = _findings([_packet(bare)])

    assert "adsız" in finding.evidence["sampled_certificates"][0]
    assert finding.evidence["invalid_date_count"] == 0


def test_long_names_are_shortened():
    [finding] = _findings([_packet(_certificate(subject_cn="a" * 255, self_signed=True))])

    assert "a" * 65 not in finding.evidence["sampled_certificates"][0]


def test_packets_without_time_are_ignored():
    """Zamansız pakette sürenin dolup dolmadığı söylenemez."""
    assert _findings([_packet(EXPIRED, epoch_time=0.0), _packet(SELF_SIGNED, epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings([_packet(SELF_SIGNED, client="2a00:1450:1::5", server="2a00:1450:2::1")])

    assert finding.source == "2a00:1450:2::1"


def test_rule_is_registered():
    from modules.rules import RULES
    assert detect_bad_certificate in RULES
