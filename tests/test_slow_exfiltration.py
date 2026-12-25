# tests/test_slow_exfiltration.py
"""Uzun süreye yayılmış veri sızdırma kuralı: SEC-SLOW-EXFIL-001."""
import random
from dataclasses import replace

import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
INSIDE, OUTSIDE = "10.70.0.55", "45.77.10.8"
THRESHOLD, WINDOW = config.SLOW_EXFIL_THRESHOLD_BYTES, config.SLOW_EXFIL_TIME_WINDOW_SECONDS
RATIO = config.SLOW_EXFIL_MIN_SENT_RATIO
# Parçalar arasında bu süre varken hız, SEC-EXFIL-001 eşiğinin yarısıdır.
PARTS, STEP = 10, 60
PART = THRESHOLD // PARTS


def _packet(offset, src, dst, sport, dport, flags="A", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 60, "src_port": sport, "dst_port": dport, "tcp_flags": flags,
    }
    return PacketInfo(**(fields | overrides))


def _transfer(offset, sent=PART, received=1000, *, src=INSIDE, dst=OUTSIDE, sport=40000, **overrides):
    """Tek bağlantı: `src` açar ve `sent` bayt gönderir, `dst` `received` bayt döner."""
    return [
        _packet(offset, src, dst, sport, 8080, "S", **({"length": 0} | overrides)),
        _packet(offset + 0.1, dst, src, 8080, sport, "SA", **({"length": received} | overrides)),
        _packet(offset + 0.2, src, dst, sport, 8080, "PA", **({"length": sent} | overrides)),
    ]


def _slow(parts=PARTS, *, start=0.0, step=STEP, **kwargs) -> list[PacketInfo]:
    return [p for i in range(parts) for p in _transfer(start + i * step, sport=40000 + i, **kwargs)]


def _findings(packets, rule_id="SEC-SLOW-EXFIL-001") -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule_id]


def test_threshold_is_inclusive():
    packets = _slow(PARTS - 1)

    assert _findings(packets + _transfer(1000, PART - 1, sport=50000)) == []
    assert len(_findings(packets + _transfer(1000, PART, sport=50000))) == 1


def test_window_end_is_exclusive():
    packets = _slow(PARTS - 1)

    assert _findings(packets + _transfer(WINDOW, sport=50000)) == []
    assert len(_findings(packets + _transfer(WINDOW - 1, sport=50000))) == 1


def test_evidence_is_complete():
    packets = _slow()
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (INSIDE, OUTSIDE, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "total_bytes": THRESHOLD, "total_received_bytes": 1000 * PARTS, "connection_count": PARTS,
        "sampled_ports": [8080], "time_window_seconds": WINDOW,
        "first_seen_epoch": T0, "last_seen_epoch": pytest.approx(T0 + (PARTS - 1) * STEP + 0.2),
    }
    assert "9 dakikaya yayılan 10 bağlantıyla 50.0 MB" in finding.description
    assert "yedekleme ve bulut" in finding.description


def test_fast_transfer_is_left_to_the_exfiltration_rule():
    """Aynı aktarım hızlıysa yalnız eski kural, yavaşsa yalnız yeni kural konuşur."""
    fast, slow = _slow(step=5), _slow()

    assert (len(_findings(fast, "SEC-EXFIL-001")), len(_findings(fast))) == (1, 0)
    assert (len(_findings(slow, "SEC-EXFIL-001")), len(_findings(slow))) == (0, 1)


def test_fast_pair_does_not_hide_a_slow_one():
    packets = _slow(step=5) + _slow(dst="45.77.10.9")

    assert [f.destination for f in _findings(packets)] == ["45.77.10.9"]


def test_sent_ratio_is_inclusive():
    weak = config.SLOW_EXFIL_WEAK_SENT_RATIO
    assert [f.severity for f in _findings(_slow(received=PART // RATIO))] == [ThreatSeverity.MEDIUM]
    # 10 kattan az ama 4 kattan çok gönderilen: görünür, yalnız önemi düşer.
    assert [f.severity for f in _findings(_slow(received=PART // RATIO + 1))] == [ThreatSeverity.LOW]
    assert [f.severity for f in _findings(_slow(received=PART // weak))] == [ThreatSeverity.LOW]
    assert _findings(_slow(received=PART // weak + 1)) == []


def test_download_from_the_same_host_does_not_hide_the_upload():
    downloads = [p for i in range(5) for p in _transfer(i * STEP, 1000, PART, sport=50000 + i)]

    assert len(_findings(_slow() + downloads)) == 1
    assert _findings(downloads * 4) == []


def test_data_pulled_from_outside_is_covered():
    """Bağlantıyı dışarısı açar, veri yine içeriden çıkar."""
    [finding] = _findings(_slow(src=OUTSIDE, dst=INSIDE, sent=1000, received=PART))

    assert (finding.source, finding.destination) == (INSIDE, OUTSIDE)
    assert finding.evidence["total_bytes"] == THRESHOLD


def test_one_long_connection_is_covered():
    """Tek bağlantı günlerce sürse de baytları toplanır."""
    packets = _transfer(0, 0) + [
        _packet(1 + i * WINDOW, INSIDE, OUTSIDE, 40000, 8080, "PA", length=PART) for i in range(PARTS)
    ]

    [finding] = _findings(packets)

    assert finding.evidence["last_seen_epoch"] == T0 + 1 + (PARTS - 1) * WINDOW


@pytest.mark.parametrize(("src", "dst"), [
    (INSIDE, "10.70.0.9"), (INSIDE, "239.255.255.250"), ("147.32.84.165", OUTSIDE),
    ("2a00:1450:4001:81b::1", "2a00:1450:4001:81b::2"),
])
def test_only_inside_to_outside_counts(src, dst):
    assert _findings(_slow(src=src, dst=dst)) == []


@pytest.mark.parametrize("src", ["fd00::5", "2a00:1450:4001:81b::1"])
def test_ipv6(src):
    outside = "2606:4700::1111"

    assert [f.source for f in _findings(_slow(src=src, dst=outside))] == [src]


def test_ipv6_upload_received_by_a_global_host_is_silent():
    """Genel adresli iki uçta veriyi yükleyen bağlantıyı açandır; indirme sızdırma değildir."""
    packets = _slow(src="2a00:1450:4001:81b::1", dst="2606:4700::1111", sent=1000, received=PART)

    assert _findings(packets) == []


def test_total_over_destinations_is_a_weaker_finding():
    """Hedef başına eşik MEDIUM verir; hiçbiri ulaşmıyorsa kaynağın toplamı LOW olarak yazılır."""
    half = PARTS // 2 + 1
    [finding] = _findings(_slow(half) + _slow(half, dst="45.77.10.9"))

    assert (finding.severity, finding.destination) == (ThreatSeverity.LOW, None)
    assert finding.evidence["sampled_hosts"] == [OUTSIDE, "45.77.10.9"]
    assert _findings(_slow(PARTS // 2 - 1) + _slow(PARTS // 2, dst="45.77.10.9")) == []


def test_unanswered_flood_is_not_a_transfer():
    packets = [p for p in _slow() if p.src_ip == INSIDE]

    assert _findings(packets) == []


def test_quiet_pair_does_not_hide_the_next_one():
    packets = _slow(2, dst="45.77.10.7") + _slow(start=30)

    assert [f.destination for f in _findings(packets)] == [OUTSIDE]


def test_separate_transfers_are_separate_findings():
    assert len(_findings(_slow() + _slow(start=WINDOW * 2))) == 2


def test_packets_without_a_time_are_not_counted():
    timeless = [replace(p, epoch_time=0.0) for p in _slow()]

    assert _findings(timeless) == []
    assert len(_findings(timeless + _slow())) == 1
