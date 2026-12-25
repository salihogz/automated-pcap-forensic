# tests/test_odd_ports.py
"""Alışılmadık portta web protokolü kuralı: SEC-ODD-PORT-001."""
import pytest

import config
from modules.app_layer.http import HttpMessage
from modules.app_layer.reader import TlsHandshake
from modules.app_layer.tls import ClientHello, ServerHello
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.odd_ports import detect_odd_port
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.10", "93.184.0.1"
ODD = 45_123

REQUEST = HttpMessage(is_response=False, method="GET", target="/")
RESPONSE = HttpMessage(is_response=True, status=200)
CLIENT_HELLO = TlsHandshake(client_hello=ClientHello(sni=None, version="TLS 1.2", offers_tls13=False))
SERVER_HELLO = TlsHandshake(server_hello=ServerHello(negotiated_version="TLS 1.2"))


def _packet(app, offset=0.0, client=CLIENT, server=SERVER, port=ODD, sport=40000, **overrides) -> PacketInfo:
    """Yön, mesajın türünden seçilir: yanıt ve ServerHello sunucudan gelir."""
    source, target = (client, sport), (server, port)
    if app in (RESPONSE, SERVER_HELLO):
        source, target = target, source
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": source[0], "dst_ip": target[0], "is_ipv6": ":" in client,
        "network_protocol": "IPv6" if ":" in client else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 300, "src_port": source[1], "dst_port": target[1],
        "tcp_flags": "PA", "app": app,
    }
    return PacketInfo(**(fields | overrides))


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-ODD-PORT-001"]


@pytest.mark.parametrize("app", [REQUEST, RESPONSE, CLIENT_HELLO, SERVER_HELLO])
def test_every_message_type_names_the_client(app):
    """Yalnız yanıtın görüldüğü kayıtta da kaynak sunucu değil istemcidir."""
    [finding] = _findings([_packet(app)])

    assert (finding.source, finding.destination) == (CLIENT, SERVER)
    assert finding.evidence["sampled_ports"] == [ODD]


def test_usual_ports_are_silent():
    packets = [_packet(REQUEST, port=port) for port in config.ODD_PORT_USUAL_HTTP_PORTS]
    packets += [_packet(CLIENT_HELLO, port=port) for port in config.ODD_PORT_USUAL_TLS_PORTS]

    assert _findings(packets) == []


def test_client_port_is_not_mistaken_for_the_service():
    assert _findings([_packet(REQUEST, port=80, sport=ODD), _packet(RESPONSE, port=80, sport=ODD)]) == []


def test_plain_http_on_tls_port_is_reported():
    assert len(_findings([_packet(REQUEST, port=443)])) == 1
    assert _findings([_packet(CLIENT_HELLO, port=443)]) == []


@pytest.mark.parametrize(("port", "severity"), [(1023, ThreatSeverity.LOW), (1024, ThreatSeverity.INFO)])
def test_system_port_boundary(port, severity):
    [finding] = _findings([_packet(REQUEST, port=port)])

    assert finding.severity is severity


def test_evidence_is_complete():
    other = "93.184.0.2"
    packets = [
        _packet(REQUEST, 2), _packet(RESPONSE, 3), _packet(CLIENT_HELLO, 1, server=other, port=50_001),
    ]

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (CLIENT, None, T0 + 1)
    assert finding.severity is ThreatSeverity.INFO
    assert finding.evidence == {
        "app_protocols": ["HTTP", "TLS"], "sampled_ports": [ODD, 50_001], "distinct_port_count": 2,
        "distinct_host_count": 2, "message_count": 3, "answered_host_count": 1,
        "sampled_servers": [f"{SERVER} port {ODD} (HTTP)", f"{other} port 50001 (TLS)"],
        "first_seen_epoch": T0 + 1, "last_seen_epoch": T0 + 3,
    }


def test_internal_and_neighbour_servers_are_silent():
    assert _findings([_packet(REQUEST, server="192.168.1.50")]) == []
    assert _findings([_packet(REQUEST, client="147.32.84.10", server="147.32.84.20")]) == []


def test_external_client_of_internal_service_is_silent():
    """İçerideki sunucunun portunu ziyaretçi seçmez."""
    assert _findings([_packet(REQUEST, client=SERVER, server=CLIENT)]) == []


def test_ftps_data_channel_is_silent():
    control = _packet(None, port=21, sport=39000, tcp_flags="S")

    assert _findings([control, _packet(CLIENT_HELLO, 1), _packet(SERVER_HELLO, 1.1)]) == []
    assert len(_findings([control, _packet(REQUEST, 1)])) == 1


def test_each_internal_client_is_reported_even_with_a_shared_server():
    packets = [_packet(REQUEST, client=f"192.168.1.{i}") for i in range(1, 6)]

    assert len(_findings(packets)) == 5


def test_public_service_with_many_visitors_is_one_finding():
    packets = [_packet(REQUEST, i, client=f"147.32.{i}.7") for i in range(1, 60)]

    [finding] = _findings(packets)

    assert finding.source == SERVER
    assert finding.evidence["distinct_host_count"] == 59


def test_client_with_many_servers_is_one_finding():
    [finding] = _findings([_packet(REQUEST, i, server=f"93.184.1.{i + 1}") for i in range(50)])

    assert finding.evidence["distinct_host_count"] == 50
    assert len(finding.evidence["sampled_servers"]) == 10


def test_packets_without_time_or_app_are_ignored():
    assert _findings([_packet(REQUEST, epoch_time=0.0), _packet(None)]) == []


def test_ipv6():
    [finding] = _findings([_packet(RESPONSE, client="2a00:1450:1::5", server="2a00:1450:2::1")])

    assert finding.source == "2a00:1450:1::5"


def test_rule_is_registered():
    from modules.rules import RULES
    assert detect_odd_port in RULES
