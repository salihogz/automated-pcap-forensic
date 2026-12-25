# tests/test_rogue_router.py
"""Sahte IPv6 yönlendirici duyurusu kuralı: SEC-ROGUE-RA-001. Duyuru yalnız IPv6'dadır."""
import random

import pytest

import config
from modules.app_layer.router_advert import RouterAdvert
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.rogue_router import detect_rogue_router

T0 = 1_700_000_000.0
ROUTER, ROGUE = "fe80::1", "fe80::66"
ROUTER_MAC, ROGUE_MAC = "aa:00:00:00:00:01", "aa:00:00:00:00:66"
PREFIX, OTHER_PREFIX = "2001:db8:1::/64", "2001:db8:66::/64"
DNS, OTHER_DNS = "2001:db8:1::53", "2001:db8:66::53"
FLOOD, FLOOD_WINDOW, OVERLAP = config.RA_FLOOD_THRESHOLD, config.RA_FLOOD_TIME_WINDOW_SECONDS, config.RA_OVERLAP_SECONDS


def _advert(offset=0.0, src=ROUTER, mac=ROUTER_MAC, prefixes=(PREFIX,), dns=(DNS,), lifetime=1800,
            **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": "ff02::1", "is_ipv6": True,
        "network_protocol": "IPv6", "transport_protocol": "ICMPv6", "application_protocol": None, "length": 110,
        "src_port": None, "dst_port": None, "tcp_flags": None, "icmp_type": 134,
        "app": RouterAdvert(lifetime, tuple(prefixes), tuple(dns), mac),
    }
    return PacketInfo(**(fields | overrides))


def _rogue(offset=10.0, **overrides) -> PacketInfo:
    return _advert(offset, **({"src": ROGUE, "mac": ROGUE_MAC, "prefixes": (OTHER_PREFIX,), "dns": (OTHER_DNS,)}
                              | overrides))


def _flood(count=FLOOD, *, start=0.0, step=0.1) -> list[PacketInfo]:
    return [
        _advert(start + i * step, f"fe80::1:{i:x}", None, (f"2001:db8:{i + 0x100:x}::/64",), ()) for i in range(count)
    ]


def _findings(*packets) -> list[ThreatFinding]:
    return detect_rogue_router(DetectionContext(list(packets)))


def test_conflict_evidence_is_complete():
    packets = [_advert(), _advert(20), _rogue(10), _rogue(15)]
    random.Random(1).shuffle(packets)

    [finding] = _findings(*packets)

    assert (finding.source, finding.destination, finding.timestamp) == (ROGUE, None, T0 + 10)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "rogue_router_count": 1, "conflicting_fields": ["DNS sunucusu", "ağ öneki"], "rogue_mac": ROGUE_MAC,
        "rogue_prefixes": [OTHER_PREFIX], "rogue_dns_servers": [OTHER_DNS],
        "known_router": ROUTER, "known_prefixes": [PREFIX], "known_dns_servers": [DNS], "packet_count": 2,
        "first_seen_epoch": T0 + 10, "last_seen_epoch": T0 + 15, "sampled_sources": [ROGUE],
    }


@pytest.mark.parametrize(("overrides", "fields"), [
    ({"prefixes": (PREFIX,)}, ["DNS sunucusu"]),
    ({"dns": (DNS,)}, ["ağ öneki"]),
    ({"prefixes": (), "lifetime": 0}, ["DNS sunucusu"]),  # yalnız DNS'i ele geçiren duyuru
])
def test_single_field_conflicts(overrides, fields):
    [finding] = _findings(_advert(), _rogue(**overrides))

    assert finding.evidence["conflicting_fields"] == fields


@pytest.mark.parametrize("overrides", [
    {"prefixes": (PREFIX,), "dns": (DNS,)},  # yedekli yönlendirici
    {"prefixes": (PREFIX, OTHER_PREFIX), "dns": (DNS,)},  # önek kısmen ortak
    {"prefixes": (), "dns": ()},  # bilgiyi DHCPv6 veriyor
    {"dns": (), "lifetime": 0},  # ağ geçidi olmayan ev otomasyonu merkezi
])
def test_compatible_second_router_is_silent(overrides):
    assert _findings(_advert(), _rogue(**overrides)) == []


@pytest.mark.parametrize(("known", "offered", "field", "severity"), [
    ((DNS,), (OTHER_DNS, DNS), "DNS sunucusu", "MEDIUM"),
    ((DNS,), (DNS, OTHER_DNS), "ek DNS sunucusu", "LOW"),
    ((OTHER_DNS, DNS), (DNS,), "ek DNS sunucusu", "LOW"),
])
def test_foreign_dns_next_to_the_real_one_is_found(known, offered, field, severity):
    """Eskiden bir ortak DNS yetiyordu; istemci ise ilk sıradakini kullanır (2. denetim H7)."""
    [finding] = _findings(_advert(dns=known), _rogue(prefixes=(PREFIX,), dns=offered))

    assert (finding.evidence["conflicting_fields"], finding.severity.value) == ([field], severity)


def test_same_dns_in_another_order_is_silent():
    assert _findings(_advert(dns=(DNS, OTHER_DNS)), _rogue(prefixes=(PREFIX,), dns=(OTHER_DNS, DNS))) == []


def test_single_router_is_silent():
    assert _findings(*(_advert(i * 200) for i in range(50))) == []


def test_router_changing_its_prefix_is_silent():
    """Sağlayıcı öneki değiştirdiğinde aynı yönlendirici yenisini duyurur."""
    assert _findings(_advert(), _advert(100, prefixes=(OTHER_PREFIX,), dns=(OTHER_DNS,))) == []


def test_spoofed_router_address_is_found_by_mac():
    [finding] = _findings(_advert(), _rogue(src=ROUTER))

    assert (finding.source, finding.evidence["rogue_mac"]) == (ROUTER, ROGUE_MAC)


def test_replaced_router_is_silent():
    assert _findings(_advert(), _rogue(OVERLAP)) == []
    assert len(_findings(_advert(), _rogue(OVERLAP - 0.5))) == 1


def test_later_rogue_is_compared_with_every_known_router():
    replaced = {"src": "fe80::2", "mac": "aa:00:00:00:00:02"}
    [finding] = _findings(_advert(), _advert(OVERLAP, **replaced), _rogue(OVERLAP + 10))

    assert finding.evidence["known_router"] == "fe80::2"


def test_several_rogues_are_one_finding():
    rogues = [_rogue(10 + i, src=f"fe80::{0x60 + i:x}") for i in range(5)]

    [finding] = _findings(_advert(), *rogues)

    assert finding.evidence["rogue_router_count"] == 5


def test_flood_threshold_and_evidence():
    assert [f.severity for f in _findings(*_flood(FLOOD - 1))] == [ThreatSeverity.MEDIUM]

    [finding] = _findings(*_flood())

    assert (finding.source, finding.timestamp) == ("VARIOUS", T0)
    assert finding.severity is ThreatSeverity.HIGH
    assert finding.evidence["advert_identity_count"] == finding.evidence["distinct_source_count"] == FLOOD
    assert len(finding.evidence["sampled_sources"]) == 10


def test_flood_window_end_is_exclusive():
    packets = _flood(FLOOD - 1)
    severities = [
        {f.severity for f in _findings(*packets, _rogue(offset))}
        for offset in (FLOOD_WINDOW, FLOOD_WINDOW - 0.5)
    ]

    assert severities == [{ThreatSeverity.MEDIUM}, {ThreatSeverity.HIGH}]


def test_flood_from_one_address_names_it():
    packets = [_rogue(i * 0.1, prefixes=(f"2001:db8:{i + 1:x}::/64",)) for i in range(FLOOD)]

    [finding] = _findings(*packets)

    assert finding.source == ROGUE


def test_packets_without_time_are_ignored():
    assert _findings(_advert(), _rogue(epoch_time=0.0)) == []
