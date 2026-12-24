# tests/test_amplification.py
"""SEC-AMPLIFICATION-001: istenmemiş büyük UDP yanıtlarının çok sayıda sunucudan gelmesi."""
import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.amplification import detect_amplification
from modules.rules.context import DetectionContext

T0 = 1_700_000_000.0
VICTIM, OTHER_VICTIM = "192.168.1.10", "192.168.1.11"
SERVERS = config.AMPLIFICATION_SERVER_THRESHOLD
WINDOW = config.AMPLIFICATION_TIME_WINDOW_SECONDS
# Tam eşik kadar sunucunun birer yanıtı bayt eşiğine de tam ulaşır.
SIZE = config.AMPLIFICATION_MIN_BYTES // SERVERS


def _udp(offset, src, sport, dst, dport, length=SIZE, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "UDP",
        "application_protocol": None, "length": length, "src_port": sport, "dst_port": dport, "tcp_flags": None,
    }
    return PacketInfo(**(fields | overrides))


def _server(i) -> str:
    return f"93.184.216.{i + 1}"


def _replies(count=SERVERS, *, victim=VICTIM, port=53, server=_server, step=0.1, start=0.0, dport=None, **overrides):
    return [
        _udp(start + i * step, server(i), port, victim, dport or 20000 + i, **overrides) for i in range(count)
    ]


def _requests(count=SERVERS, *, client=VICTIM, port=53, server=_server):
    return [_udp(i * 0.1 - 0.05, client, 20000 + i, server(i), port, 80) for i in range(count)]


def _detect(packets) -> list[ThreatFinding]:
    return detect_amplification(DetectionContext(packets))


def test_attack_is_reported_with_full_evidence():
    [finding] = _detect(_replies())

    assert (finding.rule_id, finding.severity) == ("SEC-AMPLIFICATION-001", ThreatSeverity.HIGH)
    assert (finding.source, finding.destination, finding.timestamp) == ("VARIOUS", VICTIM, T0)
    assert "DNS" in finding.description and "53" in finding.description
    assert finding.evidence == {
        "reflector_port": 53,
        "distinct_source_count": SERVERS,
        "packet_count": SERVERS,
        "total_bytes": SERVERS * SIZE,
        "time_window_seconds": WINDOW,
        "first_seen_epoch": T0,
        "last_seen_epoch": pytest.approx(T0 + (SERVERS - 1) * 0.1, abs=0.001),
        "sampled_sources": sorted(_server(i) for i in range(SERVERS))[:10],
    }


def test_one_server_below_threshold_is_silent():
    few = SERVERS - 1
    assert not _detect(_replies(SERVERS * 5, server=lambda i: _server(i % few)))


def test_one_byte_below_threshold_is_silent():
    packets = _replies()
    packets[0] = _udp(0, _server(0), 53, VICTIM, 20000, SIZE - 1)
    assert not _detect(packets)


def test_window_end_is_exclusive():
    last = SERVERS - 1
    early = _replies(last, step=0.01)
    assert not _detect([*early, _udp(WINDOW, _server(last), 53, VICTIM, 20000)])
    assert _detect([*early, _udp(WINDOW - 0.001, _server(last), 53, VICTIM, 20000)])


def test_busy_resolver_that_asked_is_silent():
    assert not _detect(_requests(200) + _replies(200))


def test_request_from_another_host_does_not_excuse_the_replies():
    assert _detect(_requests(client=OTHER_VICTIM) + _replies())


def test_request_to_another_service_does_not_excuse_the_replies():
    assert _detect(_requests(port=123) + _replies())


def test_ports_that_are_not_reflectors_are_silent():
    assert not _detect(_replies(port=443))


@pytest.mark.parametrize("port", config.AMPLIFICATION_PORTS)
def test_every_listed_service_is_named(port):
    [finding] = _detect(_replies(port=port))
    assert finding.evidence["reflector_port"] == port
    assert "farklı UDP sunucusundan" not in finding.description


def test_ntp_server_receiving_requests_from_port_123_is_silent():
    """NTP istemcisi isteği 123'ten 123'e yollar; yanıtsız kalan sunucu kurban değildir."""
    assert not _detect(_replies(2000, port=123, dport=123, length=90, step=0.001,
                                server=lambda i: f"93.184.{i // 200}.{i % 200 + 1}"))


def test_large_replies_to_the_same_port_are_reported():
    """Saldırgan sahte isteği de 123'ten yollayabilir; büyük paket istek olamaz."""
    assert _detect(_replies(200, port=123, dport=123, length=482, step=0.01))


def test_ssdp_discovery_answered_by_local_devices_is_silent():
    search = _udp(-1, VICTIM, 50000, "239.255.255.250", 1900, 200)
    replies = _replies(50, port=1900, server=lambda i: f"192.168.1.{i + 50}")
    assert not _detect([search, *replies])


def test_broadcast_request_on_a_public_network_is_silent():
    """Üniversite ağında cihazların adresi geneldir; yanıtlar yine de istenmiştir."""
    ask = _udp(-1, "147.32.84.165", 137, "147.32.84.255", 137, 92)
    replies = _replies(50, port=137, victim="147.32.84.165", server=lambda i: f"147.32.84.{i + 10}")
    assert not _detect([ask, *replies])


def test_discovery_does_not_hide_replies_from_outside():
    search = _udp(-1, VICTIM, 50000, "239.255.255.250", 1900, 200)
    assert _detect([search, *_replies(port=1900)])


def test_ipv6_discovery_answered_by_local_devices_is_silent():
    search = _udp(-1, "fe80::10", 50000, "ff02::c", 1900, 200)
    replies = _replies(50, port=1900, victim="fe80::10", server=lambda i: f"fe80::1:{i:x}")
    assert not _detect([search, *replies])


@pytest.mark.parametrize("group", ["224.0.0.251", "192.168.1.255", "ff02::fb"])
def test_multicast_announcements_are_silent(group):
    assert not _detect(_replies(50, victim=group, port=5353))


def test_one_victim_does_not_hide_the_next():
    findings = _detect(_replies(3) + _replies(victim=OTHER_VICTIM) + _replies(victim="192.168.1.12"))
    assert [f.destination for f in findings] == [OTHER_VICTIM, "192.168.1.12"]


def test_small_first_window_does_not_hide_the_next():
    small = _replies(length=60)
    assert [f.timestamp for f in _detect(small + _replies(start=WINDOW * 2))] == [T0 + WINDOW * 2]


def test_two_services_are_reported_separately():
    assert [f.evidence["reflector_port"] for f in _detect(_replies() + _replies(port=161))] == [53, 161]


def test_unsorted_packets_are_reported():
    [finding] = _detect(_replies()[::-1])
    assert finding.timestamp == T0


def test_packets_without_time_are_ignored():
    assert not _detect(_replies(epoch_time=0.0))


def test_ipv6_victim_is_reported():
    [finding] = _detect(_replies(victim="2001:db8::10", server=lambda i: f"2606:2800::{i + 1:x}"))
    assert finding.destination == "2001:db8::10"
