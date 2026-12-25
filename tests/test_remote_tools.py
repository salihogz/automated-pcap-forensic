# tests/test_remote_tools.py
"""Uzaktan yönetim programı kuralı: SEC-REMOTE-TOOL-001."""
import pytest

import config
from modules.app_layer.reader import TlsHandshake
from modules.app_layer.tls import ClientHello
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.remote_tools import _TOOL_NAMES, detect_remote_tool
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, RESOLVER, RELAY = "192.168.1.10", "192.168.1.1", "93.184.0.1"
NAME = "relay-1a2b3c4d.net.anydesk.com"


def _packet(offset, src, sport, dst, dport, protocol="TCP", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": protocol,
        "application_protocol": None, "length": 100, "src_port": sport, "dst_port": dport, "tcp_flags": None,
    }
    return PacketInfo(**(fields | overrides))


def _query(offset=0.0, name=NAME, client=CLIENT, resolver=RESOLVER, **overrides) -> PacketInfo:
    return _packet(offset, client, 50000, resolver, 53, "UDP", dns_query_name=name, dns_query_type="A", **overrides)


def _answer(offset=0.1, name=NAME, client=CLIENT, resolver=RESOLVER, ip=RELAY) -> PacketInfo:
    return _packet(
        offset, resolver, 53, client, 50000, "UDP", dns_query_name=name, dns_query_type="A",
        dns_is_response=True, dns_rcode=0, dns_answers=((ip, name),),
    )


def _hello(offset=0.0, sni=NAME, client=CLIENT, **overrides) -> PacketInfo:
    app = TlsHandshake(client_hello=ClientHello(sni=sni, version="TLS 1.2", offers_tls13=False))
    return _packet(offset, client, 40000, RELAY, 443, tcp_flags="PA", app=app, **overrides)


def _connection(offset=1.0, port=6568, client=CLIENT, server=RELAY, answered=True) -> list[PacketInfo]:
    packets = [_packet(offset, client, 41000, server, port, tcp_flags="S")]
    if answered:
        packets.append(_packet(offset + 0.1, server, port, client, 41000, tcp_flags="SA"))
    return packets


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-REMOTE-TOOL-001"]


def test_query_alone_is_info():
    [finding] = _findings([_query()])

    assert (finding.source, finding.severity) == (CLIENT, ThreatSeverity.INFO)
    assert "bağlantı görülmedi" in finding.description


def test_evidence_is_complete():
    [finding] = _findings([_query(), _answer(), *_connection(), _hello(5)])

    assert finding.severity is ThreatSeverity.LOW
    assert (finding.source, finding.destination, finding.timestamp) == (CLIENT, None, T0)
    assert finding.evidence == {
        "remote_tools": ["AnyDesk"], "matched_names": [NAME], "tls_connection_count": 1, "established_count": 1,
        "sampled_hosts": [RELAY], "sampled_ports": [6568], "total_bytes": 200,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + 5,
    }
    assert "olağan biçimde" in finding.description


def test_sni_alone_is_a_connection():
    assert [f.severity for f in _findings([_hello()])] == [ThreatSeverity.LOW]


def test_established_connection_without_sni_is_low():
    [finding] = _findings([_query(), _answer(), *_connection()])

    assert finding.severity is ThreatSeverity.LOW


def test_blocked_connection_stays_info():
    [finding] = _findings([_query(), _answer(), *_connection(answered=False)])

    assert finding.severity is ThreatSeverity.INFO


@pytest.mark.parametrize("name", [
    "notanydesk.com", "relay.notanydesk.com", "net.anydesk.com.ornek.net", "anydesk.ornek.com",  # başkasının adı
    "anydesk.com", "www.anydesk.com", "download.anydesk.com",                                    # tanıtım sitesi
    "remotedesktop.googleapis.com", "googleapis.com",
])
def test_similar_names_and_websites_are_silent(name):
    assert _findings([_query(name=name), _answer(name=name), _hello(sni=name), *_connection()]) == []


@pytest.mark.parametrize("domain", config.REMOTE_TOOL_DOMAINS)
def test_every_listed_domain_matches_and_has_a_name(domain):
    [finding] = _findings([_query(name=f"sunucu1.{domain}")])

    assert finding.evidence["remote_tools"] == [_TOOL_NAMES[domain]]


@pytest.mark.parametrize("domain", [d for d in config.REMOTE_TOOL_DOMAINS if d.count(".") > 1])
def test_listed_host_names_match_exactly(domain):
    assert len(_findings([_query(name=domain)])) == 1


def test_name_case_and_trailing_dot():
    assert len(_findings([_query(name="Relay-1.NET.AnyDesk.com.")])) == 1
    assert len(_findings([_hello(sni="Relay-1.NET.AnyDesk.com")])) == 1


def test_other_machine_on_the_same_address_is_not_blamed():
    packets = [_query(), _answer(), *_connection(client="192.168.1.99", port=443)]

    assert [(f.source, f.severity) for f in _findings(packets)] == [(CLIENT, ThreatSeverity.INFO)]


def test_resolver_repeating_the_question_is_not_blamed():
    packets = [
        _query(), _query(0.01, client=RESOLVER, resolver="8.8.8.8"),
        _answer(0.02, client=RESOLVER, resolver="8.8.8.8"), _answer(),
    ]

    assert [f.source for f in _findings(packets)] == [CLIENT]


def test_several_tools_on_one_machine_are_one_finding():
    packets = [_query(i) for i in range(50)] + [_query(60, name="router1.teamviewer.com")]

    [finding] = _findings(packets)

    assert finding.evidence["remote_tools"] == ["AnyDesk", "TeamViewer"]


def test_packets_without_time_are_ignored():
    assert _findings([_query(epoch_time=0.0), _hello(epoch_time=0.0)]) == []


def test_ipv6():
    client, server = "2a00:1450:1::5", "2a00:1450:2::1"
    packets = [
        _query(client=client, resolver="2a00:1450:1::1"),
        _answer(client=client, resolver="2a00:1450:1::1", ip=server),
        *_connection(client=client, server=server),
    ]

    [finding] = _findings(packets)

    assert (finding.source, finding.severity) == (client, ThreatSeverity.LOW)


def test_rule_is_registered():
    from modules.rules import RULES
    assert detect_remote_tool in RULES


def test_address_of_another_tool_is_not_this_machines_connection():
    """Adres başka bir programın adıyla çözülmüş; bu makine o adı hiç kullanmadı."""
    other, name = "192.168.1.20", "router1.teamviewer.com"

    findings = _findings([
        _query(), _query(client=other, name=name), _answer(client=other, name=name), *_connection(),
    ])

    assert {(f.source, f.severity) for f in findings} == {
        (CLIENT, ThreatSeverity.INFO), (other, ThreatSeverity.INFO),
    }
