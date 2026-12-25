# tests/test_audit5_false_alarms.py
"""Beşinci denetimin yanlış alarm bulguları: B-04, B-10, B-11 ve onlarla birlikte tasarlanan B-12."""
import random

import pytest

import config
from modules.models import ThreatSeverity
from modules.threat_detector import ThreatDetector
from tests.test_audit3_rules import CLIENT, OUTSIDE, SERVER, _found, _packet

CRITICAL, HIGH = ThreatSeverity.CRITICAL, ThreatSeverity.HIGH
MEDIUM, LOW = ThreatSeverity.MEDIUM, ThreatSeverity.LOW
MB = 1024 * 1024
SCAN = "SEC-PORT-SCAN-001"
FLOOD = "SEC-SYN-FLOOD-001"


def _all(packets) -> set[tuple[str, ThreatSeverity]]:
    return {(f.rule_id, f.severity) for f in ThreatDetector().detect(sorted(packets, key=lambda p: p.epoch_time))}


# --- B-04 ---


def _upload(port, megabytes=60, protocol="TCP", start=0.0):
    flags = "A" if protocol == "TCP" else None
    opening = [_packet(start, CLIENT, 50000, OUTSIDE, port, "TCP", "S")] if protocol == "TCP" else []
    return opening + [
        _packet(start + 0.1 + i, CLIENT, 50000, OUTSIDE, port, protocol, flags, length=MB) for i in range(megabytes)
    ]


@pytest.mark.parametrize(("port", "protocol", "severity"), [
    (443, "TCP", MEDIUM), (443, "UDP", MEDIUM), (22, "TCP", MEDIUM), (4444, "TCP", CRITICAL), (53, "UDP", CRITICAL),
    (8443, "TCP", CRITICAL),
])
def test_volume_alone_is_critical_only_on_an_unusual_port(port, protocol, severity):
    assert _found(_upload(port, protocol=protocol), "SEC-EXFIL-001") == [severity]


def test_unusual_channel_is_not_hidden_behind_an_https_upload():
    mixed = _upload(443, 40) + _upload(4444, 15, start=0.5)
    assert _found(sorted(mixed, key=lambda p: p.epoch_time), "SEC-EXFIL-001") == [CRITICAL]
    # Yanına karışan birkaç paket ise kararı değiştirmez.
    mixed = _upload(443, 60) + _upload(80, 2, start=0.5)
    assert _found(sorted(mixed, key=lambda p: p.epoch_time), "SEC-EXFIL-001") == [MEDIUM]


# --- B-10: yalnız yanıtların yakalandığı kayıt ---


def _dns_answers(ports, server="8.8.8.8", response=True):
    return [
        _packet(i * 0.05, server, 53, CLIENT, port, "UDP", application_protocol="DNS",
                dns_query_name="a.test" if response else None, dns_is_response=response)
        for i, port in enumerate(ports)
    ]


def _random_ports(count, first=1024):
    return random.Random(5).sample(range(first, 65536), count)


def test_dns_server_seen_one_way_is_not_a_scanner():
    assert _all(_dns_answers(_random_ports(200))) == set()
    assert _all(_dns_answers(range(1024, 1224))) == set()


@pytest.mark.parametrize("flags", ["A", "PA", "FA"])
def test_web_server_seen_one_way_is_not_a_scanner(flags):
    packets = [
        _packet(i * 0.05 + j * 0.001, OUTSIDE, 80, CLIENT, port, flags=flags)
        for i, port in enumerate(_random_ports(60)) for j in range(3)
    ]
    assert _all(packets) == set()


def test_answered_queries_are_never_unsolicited():
    ports = _random_ports(100)
    queries = [
        _packet(i * 0.05 - 0.01, CLIENT, port, "8.8.8.8", 53, "UDP", application_protocol="DNS",
                dns_query_name="a.test") for i, port in enumerate(ports)
    ]
    assert _found(queries + _dns_answers(ports), SCAN) == []
    # Kayıt başlamadan sorulmuş birkaç sorgunun yanıtı da olağandır.
    assert _found(queries[50:] + _dns_answers(ports), SCAN) == []


# --- B-12: 53. porttan ve traceroute aralığından tarama ---


ALIVE = [_packet(0, CLIENT, 40000, "93.184.216.99", 443, flags="S")]


def test_scan_from_port_53_is_seen():
    ports = list(range(40000, 40100))
    foreign = _dns_answers(ports, OUTSIDE, response=False)
    assert _found(ALIVE + foreign, SCAN) == [MEDIUM]
    assert _found(foreign, SCAN) == [LOW]
    # Dağınık portlar, sorguları yakalanmamış bir sunucunun yanıtları olabilir.
    scattered = _dns_answers(_random_ports(100, 33000), OUTSIDE, response=False)
    assert _found(scattered, SCAN) == []
    assert _found(ALIVE + scattered, SCAN) == [MEDIUM]


def test_scan_disguised_as_dns_answers_is_still_seen():
    assert _found(ALIVE + _dns_answers(range(2000, 2100), OUTSIDE), SCAN) == [LOW]


def test_ack_scan_is_seen_from_any_source_port():
    for sport, severity in ((40000, HIGH), (80, LOW)):
        scan = [_packet(i * 0.05, OUTSIDE, sport, CLIENT, 2000 + i, flags="A") for i in range(40)]
        assert _found(ALIVE + scan, SCAN) == [severity]


@pytest.mark.parametrize(("protocol", "kind"), [("ICMP", 11), ("ICMPv6", 3)])
def test_traceroute_range(protocol, kind):
    first = config.TRACEROUTE_UDP_FIRST_PORT
    probes = [_packet(i * 0.05, CLIENT, 40000, OUTSIDE, first + i, "UDP") for i in range(90)]
    assert _found(probes, SCAN) == [LOW]
    expired = _packet(0.01, "192.168.1.1", None, CLIENT, None, protocol, icmp_type=kind)
    assert _found([*probes, expired], SCAN) == []
    # Aralığın dışına taşan tarama eskisi gibi HIGH kalır.
    beyond = [_packet(i * 0.05, CLIENT, 40000, OUTSIDE, 200 + i, "UDP") for i in range(40)]
    assert HIGH in _found([*probes, expired, *beyond], SCAN)


# --- B-11 ---


def _checks(count, *client_flags, seconds=9.0, spoofed=False, one_way=False):
    """Yük dengeleyicinin yoklaması: SYN, SYN-ACK ve istemcinin verdiği bayraklar."""
    packets = []
    for i in range(count):
        client = f"100.{64 + i // 60000}.{i // 250 % 240}.{i % 250 + 1}" if spoofed else CLIENT
        there, back = (client, 20000 + i % 40000, SERVER, 80), (SERVER, 80, client, 20000 + i % 40000)
        at = i * seconds / count
        packets.append(_packet(at, *there, flags="S"))
        if not one_way:
            packets.append(_packet(at + 0.0001, *back, flags="SA"))
        packets += [_packet(at + 0.0002 * (j + 1), *there, flags=f) for j, f in enumerate(client_flags)]
    return packets


@pytest.mark.parametrize("flags", [("R",), ("A", "RA")])
def test_health_checks_are_low(flags):
    assert _found(_checks(600, *flags), FLOOD) == [LOW]
    assert {s for _rule, s in _all(_checks(600, *flags))} <= {LOW, ThreatSeverity.INFO}


def test_busy_server_seen_one_way_is_low():
    packets = _checks(600, "A", "PA", "FA", spoofed=True, one_way=True)
    assert _found(packets, FLOOD) == [LOW]


@pytest.mark.parametrize("flags", [(), ("A",)])
def test_connections_left_open_are_still_a_flood(flags):
    assert _found(_checks(600, *flags, spoofed=True), FLOOD) == [HIGH]
    assert _found(_checks(600, *flags, spoofed=True, one_way=True), FLOOD) == [HIGH]


def test_forged_acks_do_not_lower_a_flood_the_server_answers():
    packets = _checks(600, "A", "A", "A", spoofed=True, one_way=True)
    assert _found([*packets, _packet(1, SERVER, 80, OUTSIDE, 5000, flags="A")], FLOOD) == [HIGH]


def test_reset_flood_is_high_when_it_is_large_or_mixed():
    limit = config.SYN_FLOOD_PACKET_THRESHOLD * config.SYN_FLOOD_EXPLAINED_FACTOR
    assert HIGH in _found(_checks(limit + 100, "R", seconds=8), FLOOD)
    mixed = _checks(300, "R") + _checks(550, spoofed=True)
    assert _found(sorted(mixed, key=lambda p: p.epoch_time), FLOOD) == [HIGH]


def test_repeated_syns_of_one_connection_are_not_explained():
    packets = _checks(1, "R") + [
        _packet(0.001 * i + 0.1, CLIENT, 20000, SERVER, 80, flags="S") for i in range(700)
    ]
    assert _found(packets, FLOOD) == [HIGH]
