# tests/test_old_tls.py
"""Eski TLS sürümü kuralı: SEC-OLD-TLS-001."""
from dataclasses import replace

import pytest

from modules.app_layer.reader import TlsHandshake
from modules.app_layer.tls import ClientHello, ServerHello
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.old_tls import detect_old_tls
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.10", "93.184.0.1"


def _packet(offset, src, sport, dst, dport, app, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": "TLS", "length": 300, "src_port": sport, "dst_port": dport, "tcp_flags": "PA",
        "app": app,
    }
    return PacketInfo(**(fields | overrides))


def _offer(offset=0.0, version="TLS 1.2", client=CLIENT, server=SERVER, sport=40000, port=443) -> PacketInfo:
    hello = ClientHello(sni="ornek.com", version=version, offers_tls13=version == "TLS 1.3")
    return _packet(offset, client, sport, server, port, TlsHandshake(client_hello=hello))


def _choice(offset=0.1, version="TLS 1.0", client=CLIENT, server=SERVER, sport=40000, port=443, **over) -> PacketInfo:
    app = TlsHandshake(server_hello=ServerHello(negotiated_version=version))
    return _packet(offset, server, port, client, sport, app, **over)


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-OLD-TLS-001"]


@pytest.mark.parametrize("version", ["SSL 3.0", "TLS 1.0", "TLS 1.1"])
def test_old_versions_are_reported(version):
    [finding] = _findings([_choice(version=version)])

    assert finding.severity is ThreatSeverity.INFO
    assert finding.evidence["tls_versions"] == [version]


@pytest.mark.parametrize("version", ["TLS 1.2", "TLS 1.3"])
def test_current_versions_are_silent(version):
    assert _findings([_offer(), _choice(version=version)]) == []


def test_old_offer_without_old_choice_is_silent():
    """Yalnız istemcinin önerisi bilinen bağlantıda hangi sürümün kullanıldığı bilinmez."""
    assert _findings([_offer(version="TLS 1.0")]) == []


def test_evidence_is_complete():
    packets = [
        _offer(0, "TLS 1.2"), _choice(1, "TLS 1.0"),
        _offer(2, "TLS 1.1", sport=40001), _choice(3, "TLS 1.1", sport=40001),
    ]

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (SERVER, CLIENT, T0 + 1)
    assert finding.evidence == {
        "tls_versions": ["TLS 1.0", "TLS 1.1"], "connection_count": 2, "distinct_host_count": 1,
        "old_client_connection_count": 1,
        "sampled_servers": [f"{SERVER} port 443 (TLS 1.0)", f"{SERVER} port 443 (TLS 1.1)"],
        "first_seen_epoch": T0 + 1, "last_seen_epoch": T0 + 3,
    }
    assert "saldırı belirtisi değildir" in finding.description


def test_one_client_with_many_servers_is_one_finding():
    packets = [_choice(i, server=f"93.184.1.{i + 1}", sport=40000 + i) for i in range(50)]

    [finding] = _findings(packets)

    assert (finding.source, finding.destination) == (CLIENT, None)
    assert finding.evidence["distinct_host_count"] == 50
    assert len(finding.evidence["sampled_servers"]) == 10


def test_one_server_with_many_clients_is_one_finding():
    [finding] = _findings([_choice(i, client=f"192.168.1.{i + 1}") for i in range(50)])

    assert finding.source == SERVER
    assert finding.evidence["distinct_host_count"] == 50


def test_previous_offer_is_not_reused():
    """Aynı portlarda ikinci bağlantının ClientHello'su kaçırılmışsa istemci hakkında hüküm yoktur."""
    [finding] = _findings([_offer(0, "TLS 1.0"), _choice(1), _choice(500)])

    assert finding.evidence["old_client_connection_count"] == 1


def test_packets_without_time_or_app_are_ignored():
    assert _findings([_choice(epoch_time=0.0), replace(_choice(), app=None)]) == []


def test_ipv6():
    [finding] = _findings([_choice(client="2a00:1450:1::5", server="2a00:1450:2::1")])

    assert finding.source == "2a00:1450:2::1"
    assert finding.evidence["sampled_servers"] == ["2a00:1450:2::1 port 443 (TLS 1.0)"]


def test_rule_is_registered():
    from modules.rules import RULES
    assert detect_old_tls in RULES
