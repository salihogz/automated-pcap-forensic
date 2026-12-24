# tests/test_peer_to_peer.py
"""SEC-P2P-001: çok sayıda farklı dış adresle UDP konuşması."""
import random

import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.peer_to_peer import detect_peer_to_peer

T0 = 1_700_000_000.0
HOST, OTHER_HOST = "192.168.1.10", "192.168.1.11"
HOSTS, PORTS = config.P2P_HOST_THRESHOLD, config.P2P_PORT_THRESHOLD
WINDOW = config.P2P_TIME_WINDOW_SECONDS


def _udp(offset, src, sport, dst, dport, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "UDP",
        "application_protocol": None, "length": 100, "src_port": sport, "dst_port": dport, "tcp_flags": None,
    }
    return PacketInfo(**(fields | overrides))


def _peer(i) -> str:
    return f"93.184.{i // 200}.{i % 200 + 1}"


def _calls(count=HOSTS, *, src=HOST, unanswered=None, ports=None, peer=_peer, step=0.1, start=0.0, **overrides):
    """`src`'nin `count` eşi araması; ilk `unanswered` eş yanıt vermez (varsayılan: yarısı)."""
    unanswered = count // 2 if unanswered is None else unanswered
    ports = ports or count
    packets = []
    for i in range(count):
        there, back = (src, 40000, peer(i), 20000 + i % ports), (peer(i), 20000 + i % ports, src, 40000)
        packets.append(_udp(start + i * step, *there, **overrides))
        if i >= unanswered:
            packets.append(_udp(start + i * step + 0.05, *back, **overrides))
    return packets


def _detect(packets) -> list[ThreatFinding]:
    return detect_peer_to_peer(DetectionContext(packets))


def test_infected_host_is_reported_with_full_evidence():
    [finding] = _detect(_calls())

    assert (finding.rule_id, finding.severity) == ("SEC-P2P-001", ThreatSeverity.LOW)
    assert (finding.source, finding.destination, finding.timestamp) == (HOST, None, T0)
    assert "BitTorrent" in finding.description
    assert finding.evidence == {
        "distinct_host_count": HOSTS,
        "unanswered_host_count": HOSTS // 2,
        "distinct_port_count": HOSTS,
        "connection_count": HOSTS,
        "time_window_seconds": WINDOW,
        "first_seen_epoch": T0,
        "last_seen_epoch": pytest.approx(T0 + (HOSTS - 1) * 0.1),
        "sampled_hosts": sorted(_peer(i) for i in range(HOSTS))[:10],
        "sampled_ports": list(range(20000, 20010)),
    }


def test_one_peer_below_threshold_is_silent():
    assert not _detect(_calls(HOSTS - 1))


def test_repeated_calls_to_the_same_peers_do_not_count_twice():
    few = HOSTS // 2
    assert not _detect(_calls(HOSTS * 2, ports=HOSTS * 2, peer=lambda i: _peer(i % few)))


@pytest.mark.parametrize(("last_offset", "expected"), [(WINDOW - 0.01, 1), (WINDOW, 0)])
def test_window_end_is_exclusive(last_offset, expected):
    packets = [*_calls(HOSTS - 1), _udp(last_offset, HOST, 40000, "8.8.4.4", 30000)]

    assert len(_detect(packets)) == expected


@pytest.mark.parametrize(("ports", "expected"), [(PORTS, 1), (PORTS - 1, 0), (1, 0)])
def test_scan_of_few_ports_is_not_peer_to_peer(ports, expected):
    assert len(_detect(_calls(ports=ports))) == expected


def test_unanswered_ratio_boundary():
    """Kaydın ortasında başladığı kalabalık bir sunucunun istemcileri hep yanıt verir."""
    needed = round(HOSTS * config.P2P_MIN_UNANSWERED_RATIO)

    assert _detect(_calls(unanswered=needed))
    assert not _detect(_calls(unanswered=needed - 1))


def test_peer_answering_any_call_counts_as_answered():
    """Yanıtsız ADRES sayılır, yanıtsız konuşma değil."""
    second_call = [_udp(20 + i * 0.1, HOST, 40001, _peer(i), 20000 + i) for i in range(HOSTS)]

    assert not _detect(_calls(unanswered=0) + second_call)


@pytest.mark.parametrize("port", [53, 123, 443])
@pytest.mark.parametrize("ignored_side", ["src_port", "dst_port"])
def test_dns_ntp_and_quic_are_ignored(port, ignored_side):
    """Eşiğin bir altındaki P2P trafiğine eklenen servis konuşmaları eşiği doldurmaz."""
    packets = _calls(HOSTS - 1) + [
        _udp(i * 0.1, HOST, 40000, _peer(i + HOSTS), 20000 + i, **{ignored_side: port}) for i in range(HOSTS)
    ]

    assert not _detect(packets)


def test_server_contacted_by_many_clients_is_silent():
    packets = [_udp(i * 0.1, _peer(i), 20000 + i, HOST, 27015) for i in range(HOSTS * 2)]

    assert not _detect(packets)


def test_server_writing_to_its_idle_clients_is_silent():
    """Sessizlikten sonra ilk paketi sunucu gönderir; akış ondan başlamış görünür."""
    asked = [_udp(i * 0.1, _peer(i), 20000 + i, HOST, 27015) for i in range(HOSTS)]
    later = config.FLOW_UDP_IDLE_SECONDS + 60
    reminded = [_udp(later + i * 0.1, HOST, 27015, _peer(i), 20000 + i) for i in range(HOSTS)]

    assert not _detect(asked + reminded)


def test_peers_that_called_first_on_another_port_still_count():
    asked = [_udp(i * 0.01, _peer(i), 20000 + i, HOST, 27015) for i in range(HOSTS)]

    assert len(_detect(asked + _calls(start=5))) == 1


@pytest.mark.parametrize("network", ["10.0.{}.{}", "239.1.{}.{}"])
def test_internal_and_multicast_targets_are_ignored(network):
    assert not _detect(_calls(peer=lambda i: network.format(i // 200, i % 200 + 1)))


def test_tcp_connections_are_ignored():
    assert not _detect(_calls(transport_protocol="TCP", tcp_flags="S", unanswered=HOSTS))


def test_each_host_and_each_window_is_reported():
    packets = _calls() + _calls(src=OTHER_HOST) + _calls(start=1000)

    assert [(f.source, f.timestamp) for f in _detect(packets)] == [
        (HOST, T0), (HOST, T0 + 1000), (OTHER_HOST, T0),
    ]


@pytest.mark.parametrize("rejected", [{"ports": 1}, {"unanswered": 0}])
def test_rejected_window_does_not_hide_later_ones(rejected):
    packets = _calls(**rejected) + _calls(start=1000) + _calls(src=OTHER_HOST)

    assert [f.source for f in _detect(packets)] == [HOST, OTHER_HOST]


def test_packets_without_time_are_ignored():
    assert not _detect(_calls(epoch_time=0.0))
    assert not _detect([*_calls(HOSTS - 1), _udp(0, HOST, 40000, "8.8.4.4", 30000, epoch_time=0.0)])


def test_ipv6_and_packet_order():
    packets = _calls(src="2001:db8::10", peer=lambda i: f"2606:4700::{i + 1:x}")
    random.Random(1).shuffle(packets)

    [finding] = _detect(packets)
    assert finding.source == "2001:db8::10"
    assert finding.evidence["unanswered_host_count"] == HOSTS // 2
