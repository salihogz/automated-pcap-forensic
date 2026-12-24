# tests/test_name_poisoning.py
"""LLMNR/NetBIOS ad zehirleme kuralı: SEC-LLMNR-POISON-001."""
import random

import config
from modules.app_layer.dns_header import DnsHeader
from modules.app_layer.nbns import NbnsMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.name_poisoning import detect_name_poisoning

T0 = 1_700_000_000.0
ATTACKER, VICTIM = "192.168.1.66", "192.168.1.10"
THRESHOLD, WINDOW = config.NAME_POISON_NAME_THRESHOLD, config.NAME_POISON_TIME_WINDOW_SECONDS


def _packet(offset, src, dst, port, app, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "UDP",
        "application_protocol": None, "length": 90, "src_port": port, "dst_port": 50000, "tcp_flags": None,
        "app": app,
    }
    return PacketInfo(**(fields | overrides))


def _llmnr(offset=0.0, name="paylasim0", *, src=ATTACKER, dst=VICTIM, ip=None, port=5355, is_response=True,
           **overrides) -> PacketInfo:
    ips = (ip or src,) if is_response else ()
    header = DnsHeader(7, is_response, 0, name, 1, name if ips else "", ips, 30 if ips else None)
    return _packet(offset, src, dst, port, header, **overrides)


def _nbns(offset=0.0, name="PAYLASIM0", *, src=ATTACKER, dst=VICTIM, ip=None, is_response=True) -> PacketInfo:
    ips = (ip or src,) if is_response else ()
    return _packet(offset, src, dst, 137, NbnsMessage(7, is_response, name, ips))


def _poison(count=THRESHOLD, *, start=0.0, step=1.0, **overrides) -> list[PacketInfo]:
    return [_llmnr(start + i * step, f"paylasim{i}", **overrides) for i in range(count)]


def _findings(packets) -> list[ThreatFinding]:
    return detect_name_poisoning(DetectionContext(packets))


def test_threshold_is_inclusive():
    assert _findings(_poison(THRESHOLD - 1)) == []
    assert len(_findings(_poison())) == 1


def test_window_end_is_exclusive():
    packets = _poison(THRESHOLD - 1)

    assert _findings([*packets, _llmnr(WINDOW, "son")]) == []
    assert len(_findings([*packets, _llmnr(WINDOW - 0.5, "son")])) == 1


def test_evidence_is_complete():
    packets = [*_poison(), _nbns(THRESHOLD, "PAYLASIM0", dst="192.168.1.11")]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (ATTACKER, None, T0)
    assert finding.severity is ThreatSeverity.HIGH
    assert finding.evidence == {
        "claimed_name_count": THRESHOLD, "reply_packet_count": THRESHOLD + 1, "victim_count": 2,
        "answer_ip": ATTACKER, "name_protocols": ["LLMNR", "NetBIOS"], "time_window_seconds": WINDOW,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + THRESHOLD,
        "sampled_names": sorted(f"paylasim{i}" for i in range(THRESHOLD))[:10],
        "sampled_hosts": ["192.168.1.10", "192.168.1.11"],
    }


def test_single_victim_is_the_destination():
    [finding] = _findings(_poison())

    assert finding.destination == VICTIM


def test_both_protocols_count_together():
    packets = _poison(THRESHOLD - 1)

    assert len(_findings([*packets, _nbns(THRESHOLD, "BASKA")])) == 1


def test_machine_answering_for_its_own_names_is_silent():
    """Ad harf farkıyla ve NetBIOS'ta 15 karaktere kesilmiş olarak da gelir."""
    names = ["muhasebe-bilgisayar", "MUHASEBE-BILGISAYAR", "muhasebe-bilgisayar."]
    packets = [_llmnr(i, name) for i, name in enumerate(names * THRESHOLD)]
    packets += [_nbns(100, "MUHASEBE-BILGIS"), _nbns(101, "OFIS")]

    assert _findings(packets) == []


def test_wins_server_is_silent():
    """Her ada o adın sahibinin adresini verir."""
    packets = [_nbns(i, f"PC{i}", src="192.168.1.2", ip=f"192.168.1.{100 + i}") for i in range(THRESHOLD * 3)]

    assert _findings(packets) == []


def test_poisoner_pointing_to_another_machine_is_found():
    [finding] = _findings(_poison(ip="192.168.1.77"))

    assert (finding.source, finding.evidence["answer_ip"]) == (ATTACKER, "192.168.1.77")


def test_mdns_responder_is_silent():
    assert _findings(_poison(THRESHOLD * 3, port=5353)) == []


def test_machine_asking_many_names_is_silent():
    questions = _poison(THRESHOLD * 3, is_response=False)
    questions += [_nbns(i, f"AD{i}", is_response=False) for i in range(THRESHOLD * 3)]

    assert _findings(questions) == []


def test_many_machines_answering_once_are_silent():
    assert _findings([_llmnr(i, f"pc{i}", src=f"192.168.1.{i + 1}") for i in range(THRESHOLD * 3)]) == []


def test_two_waves_are_two_findings():
    first, second = _findings([*_poison(), *_poison(start=WINDOW * 3)])

    assert (first.timestamp, second.timestamp) == (T0, T0 + WINDOW * 3)


def test_packets_without_time_are_ignored():
    assert _findings([*_poison(THRESHOLD - 1), _llmnr(name="son", epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings(_poison(src="fe80::66", dst="fe80::10"))

    assert finding.source == "fe80::66"
