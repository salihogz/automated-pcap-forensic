# tests/test_arp_spoofing.py
"""ARP sahteciliği kuralı: SEC-ARP-SPOOF-001. ARP yalnız IPv4 içindir, IPv6 testi yoktur."""
import random

import pytest

import config
from modules.app_layer.arp import ArpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.arp_spoofing import detect_arp_spoofing
from modules.rules.context import DetectionContext

T0 = 1_700_000_000.0
GATEWAY, VICTIM, ATTACKER = "192.168.1.1", "192.168.1.10", "192.168.1.66"
GATEWAY_MAC, VICTIM_MAC, ATTACKER_MAC = "aa:00:00:00:00:01", "aa:00:00:00:00:10", "aa:00:00:00:00:66"
IDLE, MIN_CHANGES = config.ARP_SPOOF_IDLE_SECONDS, config.ARP_SPOOF_MIN_CHANGES


def _arp(offset, ip, mac, *, is_reply=True, target=VICTIM, epoch_time=None) -> PacketInfo:
    message = ArpMessage(is_reply, mac, ip, "00:00:00:00:00:00", target, ip == target)
    return PacketInfo(
        id=1, epoch_time=T0 + offset if epoch_time is None else epoch_time, src_ip=ip, dst_ip=target, is_ipv6=False,
        network_protocol="ARP", transport_protocol=None, application_protocol=None, length=42,
        src_port=None, dst_port=None, tcp_flags=None, app=message,
    )


def _network() -> list[PacketInfo]:
    return [_arp(0, GATEWAY, GATEWAY_MAC), _arp(1, VICTIM, VICTIM_MAC), _arp(2, ATTACKER, ATTACKER_MAC)]


def _flips(count, *, start=0.0, step=1.0, ip=GATEWAY) -> list[PacketInfo]:
    """`count` kez el değiştiren IP (ilk paket yalnız sahibini tanıtır)."""
    return [_arp(start + i * step, ip, (GATEWAY_MAC, ATTACKER_MAC)[i % 2]) for i in range(count + 1)]


def _findings(packets) -> list[ThreatFinding]:
    return detect_arp_spoofing(DetectionContext(packets))


def test_interception_evidence_is_complete():
    packets = [*_network(), _arp(10, GATEWAY, ATTACKER_MAC), _arp(11, VICTIM, ATTACKER_MAC)]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (ATTACKER, None, T0 + 10)
    assert finding.severity is ThreatSeverity.HIGH
    assert finding.evidence == {
        "attacker_mac": ATTACKER_MAC, "claimed_ip_count": 2, "claimed_ips": [GATEWAY, VICTIM],
        "previous_macs": [GATEWAY_MAC, VICTIM_MAC], "mac_change_count": 2,
        "first_seen_epoch": T0 + 10, "last_seen_epoch": T0 + 11,
    }


def test_attacker_without_own_address_is_named_by_mac():
    packets = [*_network()[:2], _arp(10, GATEWAY, ATTACKER_MAC), _arp(11, VICTIM, ATTACKER_MAC)]

    assert _findings(packets)[0].source == ATTACKER_MAC


def test_long_fight_is_one_finding():
    """Gerçek sahipler adreslerini geri alsa da onlar suçlanmaz, olay da bölünmez."""
    packets = _network()
    for round_start in range(10, 200, 10):
        packets += [_arp(round_start, GATEWAY, ATTACKER_MAC), _arp(round_start + 1, VICTIM, ATTACKER_MAC)]
        packets += [_arp(round_start + 5, GATEWAY, GATEWAY_MAC), _arp(round_start + 6, VICTIM, VICTIM_MAC)]

    [finding] = _findings(packets)

    assert finding.evidence["attacker_mac"] == ATTACKER_MAC


def test_takeovers_far_apart_are_silent():
    def taken(gap):
        return [*_network(), _arp(10, GATEWAY, ATTACKER_MAC), _arp(10 + gap, VICTIM, ATTACKER_MAC)]

    assert _findings(taken(IDLE)) == []
    assert len(_findings(taken(IDLE - 0.5))) == 1


def test_single_change_is_silent():
    """DHCP adresi başka makineye vermiş ya da ağ kartı değişmiş."""
    assert _findings([*_network(), _arp(10, VICTIM, "aa:00:00:00:00:77")]) == []


def test_failover_of_several_addresses_is_silent():
    """Yedek sunucu bütün adresleri aynı eski makineden devralır."""
    addresses = [f"192.168.1.{i}" for i in range(20, 25)]
    packets = [_arp(i, ip, GATEWAY_MAC) for i, ip in enumerate(addresses)]
    packets += [_arp(10 + i, ip, ATTACKER_MAC) for i, ip in enumerate(addresses)]

    assert _findings(packets) == []


def test_failover_does_not_hide_the_following_attack():
    packets = [_arp(0, "192.168.1.20", GATEWAY_MAC), _arp(1, VICTIM, VICTIM_MAC)]
    packets += [_arp(10, "192.168.1.20", ATTACKER_MAC), _arp(20, VICTIM, ATTACKER_MAC)]

    assert len(_findings(packets)) == 1


def test_contested_address_threshold_and_evidence():
    assert _findings(_flips(MIN_CHANGES - 1)) == []

    [finding] = _findings(_flips(MIN_CHANGES))

    assert (finding.source, finding.destination, finding.timestamp) == (GATEWAY, None, T0 + 1)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "contested_ip": GATEWAY, "mac_change_count": MIN_CHANGES, "sampled_macs": [GATEWAY_MAC, ATTACKER_MAC],
        "first_seen_epoch": T0 + 1, "last_seen_epoch": T0 + MIN_CHANGES,
    }


def test_rare_changes_are_silent():
    assert _findings(_flips(MIN_CHANGES * 3, step=IDLE)) == []


def test_two_episodes_are_two_findings():
    later = IDLE * 5
    findings = _findings([*_flips(MIN_CHANGES), *_flips(MIN_CHANGES, start=later)])

    assert len(findings) == 2


@pytest.mark.parametrize("virtual_mac", ["00:00:5e:00:01:0a", "00:00:0c:07:ac:01", "00:00:0c:9f:f0:01"])
def test_redundant_router_mac_is_only_low(virtual_mac):
    """Eskiden SESSİZDİ: saldırgan MAC'ini bu önekle değiştirip bütün kuraldan kaçabiliyordu (2. denetim H6)."""
    packets = [_arp(i, GATEWAY, (GATEWAY_MAC, virtual_mac)[i % 2]) for i in range(MIN_CHANGES * 4)]

    [finding] = _findings(packets)
    assert finding.severity is ThreatSeverity.LOW
    assert "yedekli yönlendirici" in finding.description


@pytest.mark.parametrize("virtual_mac", ["00:00:5e:00:01:07", "00:00:0c:07:ac:01"])
def test_attacker_with_a_router_like_mac_is_not_excused(virtual_mac):
    packets = [*_network(), _arp(10, GATEWAY, virtual_mac), _arp(11, VICTIM, virtual_mac)]

    [finding] = _findings(packets)
    assert (finding.severity, finding.evidence["attacker_mac"]) == (ThreatSeverity.HIGH, virtual_mac)


def test_taking_the_gateway_from_a_virtual_router_is_found():
    """Meşru ağ geçidi sanal MAC'liyken ondan adres almak eskiden hiç kaydedilmiyordu."""
    packets = [_arp(0, GATEWAY, "00:00:5e:00:01:01"), _arp(1, VICTIM, VICTIM_MAC)]
    packets += [_arp(10, GATEWAY, ATTACKER_MAC), _arp(11, VICTIM, ATTACKER_MAC)]

    assert [f.severity for f in _findings(packets)] == [ThreatSeverity.HIGH]


def test_virtual_router_taking_over_several_networks_is_only_low():
    """Aynı HSRP grubu her alt ağda aynı sanal MAC'i kullanır; hiçbiri kurban ile ağ geçidi değildir."""
    packets = [_arp(i, f"10.0.{i}.1", f"aa:00:00:00:02:{i:02x}") for i in range(4)]
    packets += [_arp(10 + i, f"10.0.{i}.1", "00:00:0c:07:ac:01") for i in range(4)]

    assert [f.severity for f in _findings(packets)] == [ThreatSeverity.LOW]


def test_load_sharing_between_virtual_macs_is_silent():
    """GLBP aynı ağ geçidi için sırayla ayrı sanal MAC'ler verir."""
    packets = [_arp(i, GATEWAY, f"00:07:b4:00:01:{1 + i % 3:02x}") for i in range(MIN_CHANGES * 4)]

    assert _findings(packets) == []


def test_address_probes_and_empty_macs_are_ignored():
    probes = [_arp(i, "0.0.0.0", f"aa:00:00:00:01:{i:02x}", is_reply=False) for i in range(MIN_CHANGES * 4)]
    empty = [_arp(i, GATEWAY, (GATEWAY_MAC, "00:00:00:00:00:00")[i % 2]) for i in range(MIN_CHANGES * 4)]

    assert _findings(probes) == []
    assert _findings(empty) == []


def test_one_machine_with_many_addresses_is_silent():
    """Vekil ARP yapan yönlendirici baştan beri bütün adresleri yanıtlar."""
    assert _findings([_arp(i, f"192.168.1.{i + 1}", GATEWAY_MAC) for i in range(100)]) == []


def test_requests_also_carry_a_claim():
    packets = _network()
    packets += [_arp(10, GATEWAY, ATTACKER_MAC, is_reply=False), _arp(11, VICTIM, ATTACKER_MAC, is_reply=False)]

    assert len(_findings(packets)) == 1


def test_packets_without_time_are_ignored():
    packets = [*_network(), _arp(10, GATEWAY, ATTACKER_MAC), _arp(0, VICTIM, ATTACKER_MAC, epoch_time=0.0)]

    assert _findings(packets) == []


HOLD = config.ARP_FAILOVER_MIN_HOLD_SECONDS
SHARED = "192.168.1.100"


def _failover(count=MIN_CHANGES, *, step=HOLD, repeat=3) -> list[PacketInfo]:
    """Ortak adresi sırayla devralan ve her devri birkaç kez duyuran iki sunucu."""
    return [
        _arp(i * step + n, SHARED, (GATEWAY_MAC, ATTACKER_MAC)[i % 2], is_reply=False, target=SHARED)
        for i in range(count + 1) for n in range(repeat)
    ]


def test_announced_failover_with_real_macs_is_only_low():
    """keepalived sanal MAC kullanmadan da çalışır; üç devir MEDIUM oluyordu (2. denetim T8)."""
    [finding] = _findings(_failover())

    assert finding.severity is ThreatSeverity.LOW
    assert "keepalived" in finding.description


def test_quick_announcements_are_a_fight_not_a_failover():
    assert [f.severity for f in _findings(_failover(step=HOLD - 1, repeat=1))] == [ThreatSeverity.MEDIUM]


def test_real_owner_answering_in_between_is_not_a_failover():
    packets = [*_failover(), _arp(HOLD * 1.5, SHARED, GATEWAY_MAC)]
    assert [f.severity for f in _findings(packets)] == [ThreatSeverity.MEDIUM]


def test_failover_look_does_not_hide_forged_answers_of_the_same_machine():
    packets = _failover()
    packets.append(_arp(0, VICTIM, VICTIM_MAC, is_reply=False, target="192.168.1.5"))
    for i in range(config.ARP_SPOOF_MIN_UNSOLICITED):
        packets.append(_arp(200 + i, GATEWAY, ATTACKER_MAC, target=VICTIM))
        packets.append(_arp(200 + i, VICTIM, ATTACKER_MAC, target=GATEWAY))

    assert ThreatSeverity.HIGH in {f.severity for f in _findings(packets)}
