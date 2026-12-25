# tests/test_dhcp_starvation.py
"""DHCP havuzunu tüketme kuralı: SEC-DHCP-STARVE-001. DHCPv6 okunmadığı için IPv6 testi yoktur."""
import random

import pytest

import config
from modules.app_layer.dhcp import DhcpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.dhcp_starvation import detect_dhcp_starvation

T0 = 1_700_000_000.0
SERVER = "192.168.1.1"
THRESHOLD, WINDOW = config.DHCP_STARVE_MAC_THRESHOLD, config.DHCP_STARVE_TIME_WINDOW_SECONDS
INVALID = config.DHCP_STARVE_INVALID_MAC_COUNT
STEP = WINDOW / (THRESHOLD * 4)  # bir dalga pencerenin dörtte birine sığar


def _mac(i: int, first="00") -> str:
    return f"{first}:1b:21:00:{i // 256:02x}:{i % 256:02x}"


def _packet(offset=0.0, mac="00:1b:21:00:00:00", kind="DISCOVER", src="0.0.0.0", dst="255.255.255.255", your_ip=None,
            **overrides) -> PacketInfo:
    message = DhcpMessage(
        message_type=kind, transaction_id=7, client_mac=mac, your_ip=your_ip, server_id=None, requested_ip=None,
        router=None, dns_servers=(), hostname="",
    )
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": False,
        "network_protocol": "IPv4", "transport_protocol": "UDP", "application_protocol": "DHCP", "length": 342,
        "src_port": 68, "dst_port": 67, "tcp_flags": None, "app": message,
    }
    return PacketInfo(**(fields | overrides))


def _wave(count=THRESHOLD, *, start=0.0, first="00", **overrides) -> list[PacketInfo]:
    return [_packet(start + i * STEP, _mac(i, first), **overrides) for i in range(count)]


def _findings(packets) -> list[ThreatFinding]:
    return detect_dhcp_starvation(DetectionContext(packets))


def test_threshold_is_inclusive():
    assert _findings(_wave(THRESHOLD - 1)) == []
    assert len(_findings(_wave())) == 1


def test_window_end_is_exclusive():
    packets = _wave(THRESHOLD - 1)

    assert _findings([*packets, _packet(WINDOW, _mac(9999))]) == []
    assert len(_findings([*packets, _packet(WINDOW - 0.5, _mac(9999))])) == 1


def test_evidence_is_complete():
    """İki teklif bu istemcilere, biri başkasına; bir istemci ikinci kez soruyor."""
    end = WINDOW / 2
    packets = _wave()
    packets += [_packet(1, _mac(i), "OFFER", SERVER, your_ip=f"192.168.1.{100 + i}") for i in (0, 1)]
    packets += [_packet(1, _mac(9999), "OFFER", SERVER, your_ip="192.168.1.200"), _packet(end, _mac(0), "REQUEST")]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == ("VARIOUS", None, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "distinct_mac_count": THRESHOLD, "invalid_mac_count": 0, "random_mac_count": 0,
        "request_count": THRESHOLD + 1, "offered_address_count": 2, "relay_address": None,
        "time_window_seconds": WINDOW, "first_seen_epoch": T0, "last_seen_epoch": T0 + end,
        "sampled_macs": [_mac(i) for i in range(10)],
    }


def test_impossible_addresses_raise_severity():
    def with_invalid(count):
        forged = [_packet(i * STEP, _mac(i, "01")) for i in range(count)]
        return _findings([*_wave(), *forged])

    [below], [finding] = with_invalid(INVALID - 1), with_invalid(INVALID)

    assert below.severity is ThreatSeverity.MEDIUM
    assert finding.severity is ThreatSeverity.HIGH
    assert finding.evidence["invalid_mac_count"] == INVALID


def test_private_phone_addresses_are_not_impossible():
    """Telefonların rastgele MAC'inde yerel bit açık, grup biti kapalıdır."""
    [finding] = _findings(_wave(first="02"))

    assert finding.severity is ThreatSeverity.MEDIUM
    assert (finding.evidence["random_mac_count"], finding.evidence["invalid_mac_count"]) == (THRESHOLD, 0)


def test_one_client_asking_repeatedly_is_silent():
    assert _findings([_packet(i * STEP) for i in range(THRESHOLD * 3)]) == []


@pytest.mark.parametrize("kind", ["OFFER", "ACK", "NAK", "RELEASE", "INFORM"])
def test_other_messages_do_not_count(kind):
    assert _findings(_wave(THRESHOLD * 2, kind=kind)) == []


def test_networks_behind_relays_are_counted_separately():
    half = THRESHOLD // 2 + 1
    first = _wave(half, src="10.0.1.1")
    second = [_packet(i * STEP, _mac(1000 + i), src="10.0.2.1") for i in range(half)]

    assert _findings([*first, *second]) == []


def test_relay_is_evidence_not_the_source():
    [finding] = _findings(_wave(src="10.0.1.1"))

    assert (finding.source, finding.evidence["relay_address"]) == ("VARIOUS", "10.0.1.1")


def test_two_waves_are_two_findings():
    first, second = _findings([*_wave(), *_wave(start=WINDOW * 3)])

    assert (first.timestamp, second.timestamp) == (T0, T0 + WINDOW * 3)


def test_packets_without_time_are_ignored():
    assert _findings([*_wave(THRESHOLD - 1), _packet(mac=_mac(9999), epoch_time=0.0)]) == []


def test_only_offers_count_as_offered_addresses():
    """Onay (ACK) aynı adresi ikinci kez bildirir; adressiz teklif ise adres vermez."""
    answers = [_packet(1, _mac(0), "ACK", SERVER, your_ip="192.168.1.50"), _packet(1, _mac(1), "OFFER", SERVER)]
    [finding] = _findings([*_wave(), *answers])
    assert finding.evidence["offered_address_count"] == 0
