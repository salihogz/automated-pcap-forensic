# tests/test_cryptomining.py
"""Kripto para madenciliği kuralı: SEC-CRYPTOMINING-001."""
import pytest

from modules.app_layer.reader import TlsHandshake
from modules.app_layer.stratum import StratumMessage
from modules.app_layer.tls import ClientHello
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.cryptomining import detect_cryptomining
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
MINER, RESOLVER, POOL = "192.168.1.10", "192.168.1.1", "93.184.0.1"
NAME = "xmr-eu1.nanopool.org"


def _packet(offset, src, sport, dst, dport, protocol="TCP", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": protocol,
        "application_protocol": None, "length": 100, "src_port": sport, "dst_port": dport, "tcp_flags": None,
    }
    return PacketInfo(**(fields | overrides))


def _query(offset=0.0, name=NAME, client=MINER, resolver=RESOLVER, **overrides) -> PacketInfo:
    return _packet(offset, client, 50000, resolver, 53, "UDP", dns_query_name=name, dns_query_type="A", **overrides)


def _answer(offset=0.1, name=NAME, client=MINER, resolver=RESOLVER, ip=POOL, **overrides) -> PacketInfo:
    fields = {
        "dns_query_name": name, "dns_query_type": "A", "dns_is_response": True, "dns_rcode": 0,
        "dns_answers": ((ip, name),),
    }
    return _packet(offset, resolver, 53, client, 50000, "UDP", **(fields | overrides))


def _hello(sni, offset=0.0, port=443, **overrides) -> PacketInfo:
    app = TlsHandshake(client_hello=ClientHello(sni=sni, version="TLS 1.3", offers_tls13=True))
    return _packet(offset, MINER, 40000, POOL, port, tcp_flags="PA", app=app, **overrides)


def _connection(offset=1.0, port=14444, client=MINER, server=POOL, answered=True) -> list[PacketInfo]:
    packets = [_packet(offset, client, 40000, server, port, tcp_flags="S")]
    if answered:
        packets.append(_packet(offset + 0.1, server, port, client, 40000, tcp_flags="SA"))
        packets.append(_packet(offset + 0.2, client, 40000, server, port, tcp_flags="PA"))
    return packets


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-CRYPTOMINING-001"]


def test_pool_query_alone_is_low():
    [finding] = _findings([_query()])

    assert (finding.source, finding.severity) == (MINER, ThreatSeverity.LOW)
    assert "bağlantı görülmedi" in finding.description


def test_evidence_is_complete():
    [finding] = _findings([_query(), _answer(), *_connection()])

    assert finding.severity is ThreatSeverity.MEDIUM
    assert (finding.source, finding.destination, finding.timestamp) == (MINER, None, T0)
    assert finding.evidence == {
        "pool_domains": ["nanopool.org"], "matched_names": [NAME], "connection_count": 1, "established_count": 1,
        "stratum_message_count": 0,
        "sampled_hosts": [POOL], "sampled_ports": [14444], "total_bytes": 300,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + 1.0,
    }


def test_unanswered_connection_stays_low():
    """Güvenlik duvarının kestiği deneme madencilik yapıldığını göstermez."""
    [finding] = _findings([_query(), _answer(), *_connection(answered=False)])

    assert finding.severity is ThreatSeverity.LOW
    assert (finding.evidence["connection_count"], finding.evidence["established_count"]) == (1, 0)


@pytest.mark.parametrize("name", [
    "nanopool.org", "www.nanopool.org",                       # tanıtım sitesi
    "eu.notnanopool.org", "eu.nanopool.org.ornek.com",        # başkasının alan adı
])
def test_website_and_similar_names_are_silent(name):
    packets = [_query(name=name), _answer(name=name), _hello(name), *_connection(port=443)]

    assert _findings(packets) == []


def test_bare_domain_counts_when_port_is_not_web():
    [finding] = _findings([_query(name="nanopool.org"), _answer(name="nanopool.org"), *_connection(port=3333)])

    assert finding.severity is ThreatSeverity.MEDIUM


def test_mining_port_without_pool_name_is_silent():
    assert _findings([p for port in (3333, 4444, 14444) for p in _connection(port=port)]) == []


def test_name_case_and_trailing_dot():
    assert len(_findings([_query(name="XMR-EU1.NanoPool.org.")])) == 1


def test_sni_without_dns():
    """Şifreli DNS kullanan makinede ad yalnız TLS el sıkışmasında görünür."""
    [finding] = _findings([_hello(NAME)])

    assert finding.source == MINER


def test_resolver_repeating_the_question_is_not_blamed():
    packets = [
        _query(), _query(0.01, client=RESOLVER, resolver="8.8.8.8"),
        _answer(0.02, client=RESOLVER, resolver="8.8.8.8"), _answer(),
    ]

    assert [f.source for f in _findings(packets)] == [MINER]


def test_response_only_capture_blames_the_client():
    assert [f.source for f in _findings([_answer()])] == [MINER]


def test_repeated_queries_are_one_finding_per_machine():
    packets = [_query(i) for i in range(100)] + [_query(5, client="192.168.1.11")]

    assert sorted(f.source for f in _findings(packets)) == [MINER, "192.168.1.11"]


def test_packets_without_time_are_ignored():
    assert _findings([_query(epoch_time=0.0), _hello(NAME, epoch_time=0.0)]) == []


def test_ipv6():
    client, server = "2a00:1450:1::5", "2a00:1450:2::1"
    packets = [
        _query(client=client, resolver="2a00:1450:1::1"),
        _answer(client=client, resolver="2a00:1450:1::1", ip=server),
        *_connection(client=client, server=server),
    ]

    [finding] = _findings(packets)

    assert (finding.source, finding.severity) == (client, ThreatSeverity.MEDIUM)


def test_rule_is_registered():
    from modules.rules import RULES
    assert detect_cryptomining in RULES


@pytest.mark.parametrize("from_miner", [True, False])
def test_stratum_to_an_unknown_pool_blames_the_miner(from_miner):
    ends = (MINER, 40000, POOL, 9999) if from_miner else (POOL, 9999, MINER, 40000)
    message = StratumMessage("mining.notify", from_miner)

    [finding] = _findings([_packet(i, *ends, app=message) for i in range(3)])

    assert (finding.source, finding.severity) == (MINER, ThreatSeverity.MEDIUM)
    assert finding.evidence["stratum_message_count"] == 3
    assert (finding.evidence["sampled_hosts"], finding.evidence["sampled_ports"]) == ([POOL], [9999])
    assert finding.evidence["last_seen_epoch"] == T0 + 2
    assert _findings([_packet(0, *ends, app=message, epoch_time=0.0)]) == []


def test_unencrypted_pool_website_is_not_mining():
    [finding] = _findings([_query(), _answer(), *_connection(port=80)])
    assert finding.severity is ThreatSeverity.LOW


def test_last_seen_is_the_latest_trace_whatever_the_order():
    [finding] = _findings([_query(50), _query(3), _query(20)])
    assert (finding.evidence["first_seen_epoch"], finding.evidence["last_seen_epoch"]) == (T0 + 3, T0 + 50)


def _stratum(src, sport, dst, dport, *, from_miner=True, offset=0.0) -> PacketInfo:
    app = StratumMessage("mining.subscribe" if from_miner else "mining.notify", from_miner)
    return _packet(offset, src, sport, dst, dport, tcp_flags="PA", app=app)


@pytest.mark.parametrize(("scanner", "target"), [(POOL, MINER), ("2606:4700::1", "fd00::10")])
def test_unanswered_stratum_probe_from_the_internet_is_silent(scanner, target):
    """Gerçek kayıtta 185.91.69.5 her adrese `mining.subscribe` gönderen bir tarayıcıydı (2. denetim T9)."""
    assert _findings([_stratum(scanner, 40000, target, 3333, offset=i) for i in range(3)]) == []


def test_internal_pool_that_answers_the_internet_is_reported():
    """Ele geçirilen makine dışarıya havuz vekili olarak hizmet veriyor olabilir."""
    packets = [_stratum(POOL, 40000, MINER, 3333), _stratum(MINER, 3333, POOL, 40000, from_miner=False, offset=1)]

    [finding] = _findings(packets)
    assert finding.evidence["sampled_hosts"] == [MINER]


def test_answer_to_another_client_does_not_expose_the_probe():
    packets = [
        _stratum(POOL, 40000, MINER, 3333),
        _stratum(MINER, 3333, "192.168.1.77", 40000, from_miner=False),
    ]
    assert [f.source for f in _findings(packets)] == ["192.168.1.77"]


@pytest.mark.parametrize("miner", [MINER, "93.184.0.9"])
def test_outgoing_stratum_needs_no_answer(miner):
    """Kampüs ağında iç makineler de genel adres kullanır; onlar susturulmaz."""
    assert [f.source for f in _findings([_stratum(miner, 40000, POOL, 3333)])] == [miner]
