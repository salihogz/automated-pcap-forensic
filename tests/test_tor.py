# tests/test_tor.py
"""Tor kullanımı kuralı: SEC-TOR-001."""
import pytest

from modules.app_layer.reader import TlsHandshake
from modules.app_layer.tls import CertificateInfo, ClientHello, ServerHello
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.tor import detect_tor
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, RESOLVER, RELAY = "192.168.1.10", "192.168.1.1", "93.184.0.1"
RANDOM_NAME = "www.x3k7q2mz5w4tr6.com"
SUBJECT, ISSUER = "www.p2h5vbnq7d.net", "www.k4rtz6mwxa.com"


def _packet(offset, src, sport, dst, dport, protocol="TCP", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": protocol,
        "application_protocol": None, "length": 200, "src_port": sport, "dst_port": dport,
        "tcp_flags": "PA" if protocol == "TCP" else None,
    }
    return PacketInfo(**(fields | overrides))


def _hello(offset=0.0, sni=RANDOM_NAME, client=CLIENT, server=RELAY, port=443, **overrides) -> PacketInfo:
    app = TlsHandshake(client_hello=ClientHello(sni=sni, version="TLS 1.3", offers_tls13=True))
    return _packet(offset, client, 40000, server, port, app=app, **overrides)


def _certificate(
    offset=0.1, subject=SUBJECT, issuer=ISSUER, client=CLIENT, server=RELAY, port=443, **overrides
) -> PacketInfo:
    info = CertificateInfo(subject, issuer, False, int(T0) - 1000, int(T0) + 1_000_000)
    app = TlsHandshake(server_hello=ServerHello("TLS 1.2"), certificate=info)
    return _packet(offset, server, port, client, 40000, app=app, **overrides)


def _query(name, offset=0.0, client=CLIENT, resolver=RESOLVER, **overrides) -> PacketInfo:
    return _packet(offset, client, 50000, resolver, 53, "UDP", dns_query_name=name, dns_query_type="A", **overrides)


def _answer(name="ornek.com", ip="93.184.9.9", offset=0.0, client=CLIENT, resolver=RESOLVER) -> PacketInfo:
    return _packet(
        offset, resolver, 53, client, 50000, "UDP", dns_query_name=name, dns_query_type="A",
        dns_is_response=True, dns_rcode=0, dns_answers=((ip, name),),
    )


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-TOR-001"]


def test_certificate_evidence_is_complete():
    [finding] = _findings([_hello(port=9001), _certificate(port=9001)])

    assert finding.severity is ThreatSeverity.LOW
    assert (finding.source, finding.destination, finding.timestamp) == (CLIENT, None, T0 + 0.1)
    assert finding.evidence == {
        "tor_traces": ["Tor biçiminde sertifika"], "connection_count": 1, "distinct_host_count": 1,
        "sampled_hosts": [RELAY], "sampled_ports": [9001], "usual_tor_ports": [9001],
        "matched_names": [SUBJECT], "first_seen_epoch": T0 + 0.1, "last_seen_epoch": T0 + 0.1,
    }
    assert "meşru bir araçtır" in finding.description


@pytest.mark.parametrize(("subject", "issuer"), [
    ("www.p2h5vbnq7d.com", ISSUER),            # konu .net olmalı
    (SUBJECT, "Ornek CA"),
    ("www.p2h5vbn.net", ISSUER),               # 7 karakter: alt sınırın altı
    ("www." + "p" * 21 + ".net", ISSUER),      # 21 karakter: üst sınırın üstü
    ("www.p2h5vbnq1d.net", ISSUER),            # 1, base32'de yoktur
    (None, None),
])
def test_other_certificates_are_silent(subject, issuer):
    assert _findings([_certificate(subject=subject, issuer=issuer)]) == []


@pytest.mark.parametrize("length", [8, 20])
def test_certificate_name_length_limits_are_inclusive(length):
    assert len(_findings([_certificate(subject=f"www.{'p' * length}.net")])) == 1


def test_random_name_without_dns_is_info():
    [finding] = _findings([_answer(), _hello()])

    assert finding.severity is ThreatSeverity.INFO
    assert finding.evidence["matched_names"] == [RANDOM_NAME]


@pytest.mark.parametrize("evidence", [
    [_query(RANDOM_NAME)],                                    # ad sorulmuş
    [_answer("baska.ornek.com", RELAY)],                      # adres bir ada çözülmüş
    [_certificate(subject=RANDOM_NAME, issuer="Ornek CA")],   # olağan sertifika
])
def test_random_looking_real_site_is_silent(evidence):
    assert _findings([_answer(), _hello(), *evidence]) == []


def test_readable_names_are_silent():
    packets = [_hello(sni=sni) for sni in ("www.google.com", "www.stackoverflow.com", None)]

    assert _findings([_answer(), *packets]) == []


def test_capture_without_dns_needs_a_tor_port():
    assert _findings([_hello()]) == []
    assert len(_findings([_hello(port=9001)])) == 1


def test_tor_port_alone_is_silent():
    assert _findings([_answer(), _hello(sni="ornek.com", port=9001)]) == []


def test_onion_query():
    [finding] = _findings([_query("abcdefghij234567.onion"), _query("onion.ornek.com")])

    assert (finding.source, finding.severity) == (CLIENT, ThreatSeverity.LOW)
    assert finding.evidence["matched_names"] == ["abcdefghij234567.onion"]


def test_resolver_repeating_the_question_is_not_blamed():
    name = "abcdefghij234567.onion"
    packets = [_query(name), _query(name, client=RESOLVER, resolver="8.8.8.8"), _answer()]

    assert [f.source for f in _findings(packets)] == [CLIENT]


def test_client_with_many_relays_is_one_finding():
    [finding] = _findings([_certificate(i, server=f"93.184.1.{i + 1}") for i in range(40)])

    assert finding.source == CLIENT
    assert finding.evidence["distinct_host_count"] == 40
    assert len(finding.evidence["sampled_hosts"]) == 10


def test_clients_sharing_a_relay_are_reported_separately():
    packets = [_certificate(client=f"192.168.1.{i}") for i in (10, 11, 12)]

    assert len(_findings(packets)) == 3


@pytest.mark.parametrize("relay", ["192.168.1.40", "147.32.84.40"])
def test_relay_in_the_network_is_one_finding(relay):
    [finding] = _findings([_certificate(i, client=f"93.184.{i}.7", server=relay) for i in range(1, 40)])

    assert finding.source == relay
    assert "aktarıcısı olabilir" in finding.description


def test_packets_without_time_are_ignored():
    packets = [
        _certificate(epoch_time=0.0), _hello(port=9001, epoch_time=0.0),
        _query("abcdefghij234567.onion", epoch_time=0.0),
    ]
    assert _findings(packets) == []


def test_ipv6():
    [finding] = _findings([_certificate(client="2a00:1450:1::5", server="2a00:1450:2::1")])

    assert finding.source == "2a00:1450:1::5"


def test_rule_is_registered():
    from modules.rules import RULES
    assert detect_tor in RULES
