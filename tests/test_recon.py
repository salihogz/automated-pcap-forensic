# tests/test_recon.py
"""Keşif kuralları: SEC-STEALTH-SCAN-001 ve SEC-PING-SWEEP-001."""
import random

import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
SCANNER, TARGET = "192.168.1.10", "192.168.1.20"
PORTS, SCAN_WINDOW = config.STEALTH_SCAN_PORT_THRESHOLD, config.STEALTH_SCAN_TIME_WINDOW_SECONDS
HOSTS, SWEEP_WINDOW = config.PING_SWEEP_HOST_THRESHOLD, config.PING_SWEEP_TIME_WINDOW_SECONDS


def _packet(offset=0.0, src=SCANNER, dst=TARGET, dport=80, flags="F", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 60, "src_port": 40000, "dst_port": dport, "tcp_flags": flags,
    }
    return PacketInfo(**(fields | overrides))


def _ping(offset=0.0, src=SCANNER, dst=TARGET, icmp_type=8, **overrides) -> PacketInfo:
    fields = {
        "dport": None, "flags": None, "src_port": None, "icmp_type": icmp_type,
        "transport_protocol": "ICMPv6" if ":" in src else "ICMP",
    }
    return _packet(offset, src, dst, **(fields | overrides))


def _scan(count=PORTS, *, start=0.0, step=1.0, **kwargs) -> list[PacketInfo]:
    return [_packet(start + i * step, dport=i + 1, **kwargs) for i in range(count)]


def _sweep(count=HOSTS, *, start=0.0, step=1.0, prefix="10.0.0.", **kwargs) -> list[PacketInfo]:
    return [_ping(start + i * step, dst=f"{prefix}{i + 1}", **kwargs) for i in range(count)]


def _findings(packets, rule_id) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule_id]


def _scans(packets) -> list[ThreatFinding]:
    return _findings(packets, "SEC-STEALTH-SCAN-001")


def _sweeps(packets) -> list[ThreatFinding]:
    return _findings(packets, "SEC-PING-SWEEP-001")


# --- Gizli tarama ---


def test_scan_threshold_is_inclusive():
    assert _scans(_scan(PORTS - 1)) == []
    assert len(_scans(_scan(PORTS))) == 1


def test_scan_window_end_is_exclusive():
    packets = _scan(PORTS - 1)

    assert _scans([*packets, _packet(SCAN_WINDOW, dport=999)]) == []
    assert len(_scans([*packets, _packet(SCAN_WINDOW - 0.5, dport=999)])) == 1


@pytest.mark.parametrize(("flags", "scan_type"), [
    ("F", "FIN"), (config.DEFAULT_FLAGS, "NULL"), ("FPU", "XMAS"),
    # ECN bitleri eklenmiş hali aynı taramadır.
    ("FEC", "FIN"), ("EC", "NULL"), ("FPUECN", "XMAS"),
])
def test_scan_type_is_named(flags, scan_type):
    [finding] = _scans(_scan(flags=flags))

    assert finding.evidence["scan_types"] == [scan_type]
    assert scan_type in finding.description


def test_scan_evidence_is_complete():
    """25 port, biri iki kez; türler ve paket sırası karışık."""
    packets = [_packet(i, dport=i + 1, flags="F" if i % 2 else "FPU") for i in range(25)]
    packets.append(_packet(25, dport=1))
    random.Random(1).shuffle(packets)

    [finding] = _scans(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (SCANNER, TARGET, T0)
    assert finding.severity is ThreatSeverity.HIGH
    assert finding.evidence == {
        "scan_types": ["FIN", "XMAS"], "distinct_port_count": 25, "packet_count": 26,
        "time_window_seconds": SCAN_WINDOW, "first_seen_epoch": T0, "last_seen_epoch": T0 + 25,
        "sampled_ports": list(range(1, 21)),
    }


@pytest.mark.parametrize("flags", ["FA", "FPA", "A", "S", "SEC", "R", "RA", "PA", "FPUA", None])
def test_ordinary_flags_are_silent(flags):
    assert _scans(_scan(PORTS * 3, flags=flags)) == []


def test_repeated_packets_to_one_port_are_silent():
    assert _scans([_packet(i, dport=80) for i in range(PORTS * 3)]) == []


def test_ports_of_different_targets_are_not_added_up():
    assert _scans([_packet(i, dst=f"192.168.1.{i + 20}", dport=i + 1) for i in range(PORTS)]) == []


def test_quiet_pair_does_not_hide_the_next_scan():
    packets = [*_scan(2, src="192.168.1.2", start=-10), *_scan(), *_scan(dst="192.168.1.21")]

    assert [f.destination for f in _scans(packets)] == [TARGET, "192.168.1.21"]


def test_two_scan_waves_are_two_findings():
    first, second = _scans([*_scan(), *_scan(PORTS + 3, start=SCAN_WINDOW * 3)])

    assert (first.evidence["distinct_port_count"], second.evidence["distinct_port_count"]) == (PORTS, PORTS + 3)


def test_scan_packets_without_time_or_port_are_ignored():
    assert _scans([*_scan(PORTS - 1), _packet(dport=999, epoch_time=0.0)]) == []
    assert _scans([_packet(dport=i + 1, epoch_time=0.0) for i in range(PORTS)]) == []
    assert _scans([*_scan(PORTS - 1), _packet(dport=None)]) == []


def test_ipv6_scan():
    [finding] = _scans(_scan(src="2001:db8::1", dst="2001:db8::2"))

    assert (finding.source, finding.destination) == ("2001:db8::1", "2001:db8::2")


# --- Ping ile keşif ---


def test_sweep_threshold_is_inclusive():
    assert _sweeps(_sweep(HOSTS - 1)) == []
    assert len(_sweeps(_sweep(HOSTS))) == 1


def test_sweep_window_end_is_exclusive():
    packets = _sweep(HOSTS - 1)

    assert _sweeps([*packets, _ping(SWEEP_WINDOW, dst="10.0.9.9")]) == []
    assert len(_sweeps([*packets, _ping(SWEEP_WINDOW - 0.5, dst="10.0.9.9")])) == 1


def test_sweep_evidence_is_complete():
    packets = [*_sweep(), _ping(HOSTS, dst="10.0.0.1")]
    random.Random(1).shuffle(packets)

    [finding] = _sweeps(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (SCANNER, None, T0)
    assert finding.severity is ThreatSeverity.LOW
    assert finding.evidence == {
        "distinct_host_count": HOSTS, "packet_count": HOSTS + 1, "time_window_seconds": SWEEP_WINDOW,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + HOSTS,
        "sampled_hosts": sorted(f"10.0.0.{i + 1}" for i in range(HOSTS))[:10],
    }
    assert f"{HOSTS} farklı" in finding.description


def test_pinging_one_host_is_silent():
    assert _sweeps([_ping(i) for i in range(HOSTS * 2)]) == []


@pytest.mark.parametrize("icmp_type", [0, 3, 11, None])
def test_replies_and_errors_are_silent(icmp_type):
    """Çok kişinin ping attığı sunucunun yanıtları da çok farklı hosta gider."""
    assert _sweeps(_sweep(HOSTS * 2, icmp_type=icmp_type)) == []


def test_one_host_pinged_by_many_is_silent():
    assert _sweeps([_ping(i, src=f"10.0.0.{i + 1}") for i in range(HOSTS * 2)]) == []


def test_quiet_source_does_not_hide_the_next_sweep():
    packets = [*_sweep(2, src="192.168.1.2", start=-10), *_sweep(), *_sweep(src="192.168.1.11")]

    assert [f.source for f in _sweeps(packets)] == [SCANNER, "192.168.1.11"]


def test_two_sweep_waves_are_two_findings():
    first, second = _sweeps([*_sweep(), *_sweep(HOSTS + 3, start=SWEEP_WINDOW * 3)])

    assert (first.evidence["distinct_host_count"], second.evidence["distinct_host_count"]) == (HOSTS, HOSTS + 3)


def test_pings_without_time_are_ignored():
    assert _sweeps([*_sweep(HOSTS - 1), _ping(dst="10.0.9.9", epoch_time=0.0)]) == []
    assert _sweeps([_ping(dst=f"10.0.0.{i + 1}", epoch_time=0.0) for i in range(HOSTS)]) == []


def test_ipv6_sweep():
    [finding] = _sweeps(_sweep(src="2001:db8::1", prefix="2001:db8:1::", icmp_type=128))

    assert finding.source == "2001:db8::1"
