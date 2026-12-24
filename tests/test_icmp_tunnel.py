# tests/test_icmp_tunnel.py
"""SEC-ICMP-TUNNEL-001: boyu istekle uyuşmayan ping yanıtları."""
import random

import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.icmp_tunnel import detect_icmp_tunnel

T0 = 1_700_000_000.0
CLIENT, SERVER, OTHER = "192.168.1.10", "93.184.216.34", "93.184.216.35"
SIZES, REPLIES = config.ICMP_TUNNEL_SIZE_THRESHOLD, config.ICMP_TUNNEL_REPLY_THRESHOLD
WINDOW, TIMEOUT = config.ICMP_TUNNEL_TIME_WINDOW_SECONDS, config.ICMP_TUNNEL_REPLY_TIMEOUT_SECONDS


def _echo(offset, length, *, reply=False, client=CLIENT, server=SERVER, **overrides) -> PacketInfo:
    v6 = ":" in client
    src, dst = (server, client) if reply else (client, server)
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": v6,
        "network_protocol": "IPv6" if v6 else "IPv4", "transport_protocol": "ICMPv6" if v6 else "ICMP",
        "application_protocol": None, "length": length, "src_port": None, "dst_port": None, "tcp_flags": None,
        "icmp_type": (129 if v6 else 0) if reply else (128 if v6 else 8),
    }
    return PacketInfo(**(fields | overrides))


def _ping(offset, request, reply=None, **kwargs) -> list[PacketInfo]:
    reply = request if reply is None else reply
    return [_echo(offset, request, **kwargs), _echo(offset + 0.02, reply, reply=True, **kwargs)]


def _tunnel(count=REPLIES, sizes=SIZES, *, start=0.0, step=1.0, **kwargs) -> list[PacketInfo]:
    """İstekler 74 bayt; yanıtlar 200'den başlayan `sizes` farklı boyda."""
    return [p for i in range(count) for p in _ping(start + i * step, 74, 200 + 100 * (i % sizes), **kwargs)]


def _detect(packets) -> list[ThreatFinding]:
    return detect_icmp_tunnel(DetectionContext(packets))


def test_tunnel_is_reported_with_full_evidence():
    [finding] = _detect(_tunnel())

    assert (finding.rule_id, finding.severity) == ("SEC-ICMP-TUNNEL-001", ThreatSeverity.HIGH)
    assert (finding.source, finding.destination) == (CLIENT, SERVER)
    assert finding.timestamp == pytest.approx(T0 + 0.02)
    assert finding.evidence == {
        "mismatched_reply_count": REPLIES,
        "distinct_reply_size_count": SIZES,
        "smallest_reply_bytes": 200,
        "largest_reply_bytes": 200 + 100 * (SIZES - 1),
        "total_bytes": sum(200 + 100 * (i % SIZES) for i in range(REPLIES)),
        "time_window_seconds": WINDOW,
        "first_seen_epoch": pytest.approx(T0 + 0.02),
        "last_seen_epoch": pytest.approx(T0 + REPLIES - 1 + 0.02),
    }


@pytest.mark.parametrize(("count", "sizes"), [(REPLIES - 1, SIZES), (REPLIES * 2, SIZES - 1)])
def test_just_below_either_threshold_is_silent(count, sizes):
    assert not _detect(_tunnel(count, sizes))


@pytest.mark.parametrize(("last_offset", "expected"), [(WINDOW - 0.5, 1), (WINDOW, 0)])
def test_window_end_is_exclusive(last_offset, expected):
    """Beşinci farklı boy pencerenin tam sonunda gelirse sayılmaz."""
    packets = [_echo(0, 74), *(_echo(i, 200 + 100 * (i % (SIZES - 1)), reply=True) for i in range(SIZES - 1))]
    packets += [_echo(SIZES + i * 0.1, 200 + 100 * (SIZES - 2), reply=True) for i in range(REPLIES)]
    packets.append(_echo(last_offset, 900, reply=True))

    assert len(_detect(packets)) == expected


@pytest.mark.parametrize("size", [98, 1442])
def test_ordinary_and_large_ping_are_silent(size):
    assert not _detect([p for i in range(300) for p in _ping(i * 0.2, size)])


def test_ping_sweeping_many_sizes_is_silent():
    assert not _detect([p for i in range(300) for p in _ping(i * 0.1, 100 + i)])


def test_mtu_discovery_is_silent_even_if_capture_shifts_one_direction():
    """Yalnız bir yönde VLAN etiketi görünürse bütün yanıtlar 4 bayt farklıdır."""
    sizes = [1000, 1250, 1375, 1438, 1470, 1486, 1494, 1498, 1500, 1501]

    assert not _detect([p for i, size in enumerate(sizes) for p in _ping(i, size + 4, size)])


def test_truncated_and_padded_replies_are_silent():
    packets = [p for i in range(200) for p in _ping(i * 0.2, 1000 + i, 106)]
    packets += [p for i in range(50) for p in _ping(50 + i * 0.1, 43 + i % 15, 60)]

    assert not _detect(packets)


def test_replies_without_any_request_are_silent():
    """Yansıtmalı flood ve tek yönlü kayıt: karşılaştırılacak istek yok."""
    assert not _detect([p for p in _tunnel(100) if p.icmp_type == 0])


@pytest.mark.parametrize(("delay", "expected"), [(TIMEOUT, 0), (TIMEOUT + 1, 1)])
def test_reply_matches_only_a_recent_request(delay, expected):
    """Uzun tünelde her boy er geç bir istekte görülür; eski istek yanıtı aklamaz."""
    packets = []
    for i in range(REPLIES):
        size = 200 + i
        packets += [_echo(i, size), _echo(i + delay, size, reply=True)]

    assert len(_detect(packets)) == expected


def test_only_echo_messages_count():
    """Yönlendiricinin "ulaşılamaz" iletileri değişken boylu olabilir."""
    packets = [_echo(0, 74), *(_echo(i, 200 + i, reply=True, icmp_type=3) for i in range(1, 50))]

    assert not _detect(packets)


def test_direction_comes_from_the_request_sender():
    [finding] = _detect(_tunnel(client=SERVER, server=CLIENT))

    assert (finding.source, finding.destination) == (SERVER, CLIENT)


def test_pairs_are_not_mixed():
    """Her host çiftinin isteği kendi yanıtını aklar; boylar çiftler arasında toplanmaz."""
    half = SIZES // 2 + 1
    assert not _detect(_tunnel(sizes=half) + _tunnel(sizes=half, server=OTHER))


def test_each_pair_and_each_window_is_reported():
    packets = _tunnel() + _tunnel(server=OTHER) + _tunnel(start=1000)

    assert [(f.destination, round(f.timestamp - T0)) for f in _detect(packets)] == [
        (SERVER, 0), (SERVER, 1000), (OTHER, 0),
    ]


def test_rejected_window_does_not_hide_later_ones():
    packets = _tunnel(REPLIES - 1) + _tunnel(start=1000) + _tunnel(server=OTHER)

    assert [f.destination for f in _detect(packets)] == [SERVER, OTHER]


def test_packets_without_time_or_address_are_ignored():
    assert not _detect(_tunnel(epoch_time=0.0))
    assert not _detect(_tunnel(src_ip=None, dst_ip=None))


def test_ordinary_ping_in_disordered_capture_is_silent():
    """Birleştirilmiş kayıtta yanıt kendi isteğinden önce yazılmış olabilir."""
    packets = [p for i in range(100) for p in _ping(i * 0.2, 100 + i)]

    assert not _detect(packets[::-1])


def test_ipv6_and_packet_order():
    packets = _tunnel(client="2001:db8::10", server="2606:4700::1")
    random.Random(1).shuffle(packets)

    [finding] = _detect(packets)
    assert finding.source == "2001:db8::10"
    assert finding.evidence["mismatched_reply_count"] == REPLIES
