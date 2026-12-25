# tests/test_snmp_default.py
"""Varsayılan SNMP parolası kuralı: SEC-SNMP-DEFAULT-001."""
import random

import config
from modules.app_layer.snmp import SnmpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
MANAGER, DEVICE = "192.168.1.10", "192.168.1.1"
HOSTS, WINDOW = config.SNMP_SEARCH_HOST_THRESHOLD, config.SNMP_SEARCH_TIME_WINDOW_SECONDS


def _packet(operation="GET", offset=0.0, *, client=MANAGER, device=DEVICE, default=True, number=1, error=None,
            **overrides) -> PacketInfo:
    is_response = operation == "RESPONSE"
    ends = (device, client, 161, 50000) if is_response else (client, device, 50000, 161)
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": ends[0], "dst_ip": ends[1], "is_ipv6": ":" in client,
        "network_protocol": "IPv6" if ":" in client else "IPv4", "transport_protocol": "UDP",
        "application_protocol": "SNMP", "length": 90, "src_port": ends[2], "dst_port": ends[3], "tcp_flags": None,
        "app": SnmpMessage("2c", operation, default, number, (error or 0) if is_response else None),
    }
    return PacketInfo(**(fields | overrides))


def _search(count, *, start=0.0, step=1.0, **fields) -> list[PacketInfo]:
    return [_packet(offset=start + i * step, device=f"192.168.2.{i + 1}", **fields) for i in range(count)]


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-SNMP-DEFAULT-001"]


def test_accepted_read_evidence():
    packets = [_packet(), _packet("RESPONSE", 1), _packet(offset=5, number=2), _packet("RESPONSE", 6, number=2)]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (DEVICE, None, T0 + 1)
    assert finding.severity is ThreatSeverity.LOW
    assert finding.evidence == {
        "distinct_host_count": 1, "sampled_hosts": [DEVICE], "distinct_source_count": 1,
        "sampled_sources": [MANAGER], "reply_count": 2, "first_seen_epoch": T0 + 1, "last_seen_epoch": T0 + 6,
    }


def test_accepted_change_is_high():
    [finding] = _findings([_packet("SET"), _packet("RESPONSE", 1)])

    assert finding.severity is ThreatSeverity.HIGH


def test_refused_change_still_proves_read_access():
    [finding] = _findings([_packet("SET"), _packet("RESPONSE", 1, error=17)])

    assert finding.severity is ThreatSeverity.LOW


def test_reused_request_number_is_not_a_change():
    [finding] = _findings([_packet("SET"), _packet("GET", 5), _packet("RESPONSE", 6)])

    assert finding.severity is ThreatSeverity.LOW


def test_changed_community_is_silent():
    assert _findings([_packet(default=False), _packet("RESPONSE", 1, default=False)]) == []


def test_monitoring_many_devices_is_one_finding():
    packets = [p for i in range(60) for p in (
        _packet(offset=i, device=f"192.168.3.{i + 1}"), _packet("RESPONSE", i + 0.5, device=f"192.168.3.{i + 1}"),
    )]

    [finding] = _findings(packets)

    assert (finding.source, finding.evidence["distinct_host_count"]) == ("VARIOUS", 60)
    assert len(finding.evidence["sampled_hosts"]) == 10


def test_unanswered_search_threshold():
    assert _findings(_search(HOSTS - 1)) == []
    [finding] = _findings(_search(HOSTS))

    assert (finding.severity, finding.source) == (ThreatSeverity.LOW, MANAGER)
    assert finding.evidence["unanswered_host_count"] == HOSTS


def test_search_window_end_is_exclusive():
    packets = _search(HOSTS - 1)

    assert _findings([*packets, _packet(offset=WINDOW, device="192.168.9.9")]) == []
    assert len(_findings([*packets, _packet(offset=WINDOW - 0.5, device="192.168.9.9")])) == 1


def test_long_search_is_one_finding():
    assert len(_findings(_search(200, step=WINDOW / 20))) == 1


def test_client_looking_for_one_printer_is_silent():
    """Windows yazıcı izleyicisi kapalı yazıcıyı saatlerce sorar."""
    assert _findings([_packet(offset=i * 10) for i in range(200)]) == []


def test_traps_and_reversed_ports_are_ignored():
    assert _findings([_packet("TRAP", dst_port=162)]) == []
    assert _findings([_packet("RESPONSE", src_port=50000, dst_port=161)]) == []


def test_packets_without_time_are_ignored():
    assert _findings([_packet("RESPONSE", epoch_time=0.0), *_search(HOSTS * 2, epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings([_packet("RESPONSE", client="fd00::10", device="fd00::1")])

    assert finding.source == "fd00::1"
