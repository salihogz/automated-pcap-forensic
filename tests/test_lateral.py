# tests/test_lateral.py
"""İç ağda yayılma kuralı: SEC-LATERAL-001."""
import random
from dataclasses import replace

import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
SOURCE = "10.70.1.9"
THRESHOLD, WINDOW = config.LATERAL_HOST_THRESHOLD, config.LATERAL_TIME_WINDOW_SECONDS


def _host(i: int) -> str:
    return f"10.70.2.{i + 10}"


def _packet(offset, src, dst, sport, dport, flags="A", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 60, "src_port": sport, "dst_port": dport, "tcp_flags": flags,
    }
    return PacketInfo(**(fields | overrides))


def _connection(offset, src=SOURCE, dst="10.70.2.10", dport=445, sport=40000, *, answered=True) -> list[PacketInfo]:
    packets = [_packet(offset, src, dst, sport, dport, "S")]
    if answered:
        packets.append(_packet(offset + 0.01, dst, src, dport, sport, "SA"))
    return packets


def _spread(count=THRESHOLD, *, start=0.0, step=1.0, host=_host, **kwargs) -> list[PacketInfo]:
    return [
        packet for i in range(count)
        for packet in _connection(start + i * step, dst=host(i), sport=40000 + i, **kwargs)
    ]


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-LATERAL-001"]


def test_threshold_is_inclusive():
    assert _findings(_spread(THRESHOLD - 1)) == []
    assert len(_findings(_spread(THRESHOLD))) == 1


def test_window_end_is_exclusive():
    packets = _spread(THRESHOLD - 1)

    assert _findings(packets + _connection(WINDOW, dst=_host(90))) == []
    assert len(_findings(packets + _connection(WINDOW - 0.5, dst=_host(90)))) == 1


def test_evidence_is_complete():
    """Bir makineye ikinci kez, başka porttan bağlanılmış; paket sırası karışık."""
    packets = _spread() + _connection(THRESHOLD, dst=_host(0), dport=3389, sport=50000)
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (SOURCE, None, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "distinct_host_count": THRESHOLD, "connection_count": THRESHOLD + 1, "sampled_ports": [445, 3389],
        "time_window_seconds": WINDOW, "first_seen_epoch": T0, "last_seen_epoch": T0 + THRESHOLD,
        "sampled_hosts": sorted(_host(i) for i in range(THRESHOLD))[:10],
    }
    assert f"{THRESHOLD} farklı iç makineye" in finding.description
    assert "port 445, 3389" in finding.description
    assert "yönetim ve yedekleme sunucuları" in finding.description


@pytest.mark.parametrize("port", [139, 445, 3389, 5985, 5986])
def test_every_management_port_is_watched(port):
    assert len(_findings(_spread(dport=port))) == 1


@pytest.mark.parametrize("port", [22, 80, 443])
def test_other_ports_are_silent(port):
    assert _findings(_spread(THRESHOLD * 2, dport=port)) == []


def test_unanswered_targets_are_left_to_the_sweep_rule():
    assert _findings(_spread(THRESHOLD * 2, answered=False)) == []


def test_busy_file_server_is_silent():
    """Çok istemci, tek hedef: yayılmanın tersi yönde."""
    packets = [
        p for i in range(THRESHOLD * 3) for p in _connection(i, src=_host(i), dst="10.70.1.5", sport=40000 + i)
    ]

    assert _findings(packets) == []


def test_repeated_connections_to_one_server_are_silent():
    assert _findings(_spread(THRESHOLD * 3, host=lambda _: _host(0))) == []


def test_external_ends_are_not_internal_spread():
    """Dışarıdaki hedefler yayılma değildir; dışarıdan gelen kaynak da iç makine değildir."""
    assert _findings(_spread(THRESHOLD * 2, host=lambda i: f"93.184.{i}.7")) == []
    assert _findings(_spread(THRESHOLD * 2, src="93.184.216.34")) == []


def test_networks_with_public_addresses_inside_are_covered():
    assert len(_findings(_spread(src="147.32.84.165", host=lambda i: f"147.32.84.{i + 1}"))) == 1


@pytest.mark.parametrize("prefix", ["fd00:1::", "2a00:1450:4001:81b::"])
def test_ipv6(prefix):
    assert len(_findings(_spread(src=f"{prefix}ffff", host=lambda i: f"{prefix}{i + 1:x}"))) == 1


def test_quiet_client_does_not_hide_the_next_source():
    packets = _spread(3, src="10.70.1.2") + _spread(start=50)

    assert [f.source for f in _findings(packets)] == [SOURCE]


def test_separate_waves_are_separate_findings():
    assert len(_findings(_spread() + _spread(start=WINDOW * 2, host=lambda i: _host(i + 50)))) == 2


def test_packets_without_a_time_are_not_counted():
    timeless = [replace(p, epoch_time=0.0) for p in _spread(THRESHOLD * 2)]

    assert _findings(timeless) == []
    assert len(_findings(timeless + _spread())) == 1
