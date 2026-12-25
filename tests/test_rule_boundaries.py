"""Kuralların eşik, pencere ve gruplama sınırları.

Mutasyon testi (koda bilerek hata ekleme), kurallar saldırıyı genel olarak
yakaladığı halde şu hataların HİÇBİR testte görünmediğini gösterdi: eşikte
`>=` yerine `>`, eşik altı bir gruptan sonra taramanın durması (`continue`
yerine `break`), pencere sayacının önceki dalgadan artık taşıması ve bulgudaki
zaman/örnek alanlarının boş kalması. Hepsi sessiz birer kaçırılmış saldırı ya da
yanlış kanıt demektir; aynı beklentiler burada her hacim kuralına uygulanır.
"""
from collections.abc import Callable
from dataclasses import dataclass, replace

import pytest

import config
from modules import analysis, risk
from modules.intel_consensus import CONSENSUS_SUSPICIOUS, summarize_threat_intel
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules import dns_names, exfiltration
from modules.rules.connections import collect_failed_syns, collect_flow_initiators
from modules.threat_detector import ThreatDetector
from modules.threat_intel import NormalizedIOCResult, _utc_now

T0 = 1_700_000_000.0
MB = 1024 * 1024


def _packet(src: str, dst: str, sport: int, dport: int, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 60, "src_port": sport, "dst_port": dport, "tcp_flags": "S",
    }
    return PacketInfo(**(fields | overrides))


@dataclass(frozen=True)
class Attack:
    """Bir kuralın saydığı birimi üreten tarif: `unit(grup, i)` -> i. paket."""

    rule_id: str
    threshold: int
    window: int
    unit: Callable[[int, int], PacketInfo]
    source: Callable[[int], str]
    destination: Callable[[int], str | None]
    count_key: str
    sample_key: str | None = None
    samples: tuple = ()

    def packets(self, count: int, *, group: int = 1, start: float = T0, step: float = 0.001) -> list[PacketInfo]:
        return [replace(self.unit(group, i), epoch_time=start + i * step) for i in range(count)]

    def findings(self, packets: list[PacketInfo]) -> list[ThreatFinding]:
        return [f for f in ThreatDetector().detect(packets) if f.rule_id == self.rule_id]


def _attacker(group: int) -> str:
    return f"192.168.1.{group}"


def _target(_group: int) -> str:
    return "192.168.9.9"


ATTACKS = [
    Attack(
        "SEC-PORT-SCAN-001", config.PORT_SCAN_PORT_THRESHOLD, config.PORT_SCAN_TIME_WINDOW_SECONDS,
        lambda g, i: _packet(_attacker(g), _target(g), 50000, 1000 + i, transport_protocol="UDP", tcp_flags=None),
        _attacker, _target, "distinct_port_count", "sampled_ports", tuple(range(1000, 1010)),
    ),
    Attack(
        "SEC-SYN-SCAN-001", config.SYN_SCAN_PORT_THRESHOLD, config.SYN_SCAN_TIME_WINDOW_SECONDS,
        lambda g, i: _packet(_attacker(g), _target(g), 50000, 1000 + i),
        _attacker, _target, "distinct_port_count", "sampled_ports", tuple(range(1000, 1010)),
    ),
    Attack(
        "SEC-HOST-SWEEP-001", config.HOST_SWEEP_HOST_THRESHOLD, config.HOST_SWEEP_TIME_WINDOW_SECONDS,
        lambda g, i: _packet(_attacker(g), f"192.168.7.{100 + i}", 50000 + i, 445),
        _attacker, lambda _g: None, "distinct_host_count", "sampled_hosts",
        tuple(f"192.168.7.{100 + i}" for i in range(10)),
    ),
    Attack(
        "SEC-SYN-FLOOD-001", config.SYN_FLOOD_PACKET_THRESHOLD, config.SYN_FLOOD_TIME_WINDOW_SECONDS,
        lambda g, i: _packet("192.168.5.5", f"192.168.9.{g}", 1024 + i, 80),
        lambda _g: "192.168.5.5", lambda g: f"192.168.9.{g}", "packet_count", "sampled_sources", ("192.168.5.5",),
    ),
    Attack(
        "SEC-ICMP-FLOOD-001", config.ICMP_FLOOD_PACKET_THRESHOLD, config.ICMP_FLOOD_TIME_WINDOW_SECONDS,
        lambda g, _i: replace(
            _packet(_attacker(g), _target(g), 0, 0),
            transport_protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_type=8,
        ),
        _attacker, _target, "packet_count",
    ),
    Attack(
        "SEC-FAILED-TCP-001", config.FAILED_TCP_ATTEMPT_THRESHOLD, config.FAILED_TCP_TIME_WINDOW_SECONDS,
        lambda g, i: _packet(_attacker(g), _target(g), 50000 + i, 443),
        _attacker, _target, "failed_attempt_count", "sampled_target_ports", (443,),
    ),
    Attack(
        "SEC-DNS-TUNNEL-001", config.DNS_TUNNEL_QUERY_COUNT_THRESHOLD, config.DNS_TUNNEL_TIME_WINDOW_SECONDS,
        lambda g, i: _packet(
            _attacker(g), "192.168.1.250", 40000, 53, transport_protocol="UDP", tcp_flags=None,
            application_protocol="DNS", dns_query_name=f"{i:03d}{'Ab' * 12}.kotu.com", dns_query_type="TXT",
        ),
        _attacker, lambda _g: None, "distinct_query_count", "sampled_queries",
        tuple(f"{i:03d}{'Ab' * 12}.kotu.com" for i in range(5)),
    ),
    Attack(
        "SEC-EXFIL-001", config.EXFILTRATION_THRESHOLD // MB, config.EXFILTRATION_TIME_WINDOW_SECONDS,
        lambda g, _i: _packet(_attacker(g), "93.184.216.34", 50000, 443, tcp_flags="A", length=MB),
        _attacker, lambda _g: "93.184.216.34", "total_megabytes",
    ),
    Attack(
        "SEC-UDP-FLOOD-001", config.UDP_FLOOD_PACKET_THRESHOLD, config.UDP_FLOOD_TIME_WINDOW_SECONDS,
        lambda g, i: _packet(
            "192.168.5.5", f"192.168.9.{g}", 1043, 161 + i % 3, transport_protocol="UDP", tcp_flags=None,
        ),
        lambda _g: "192.168.5.5", lambda g: f"192.168.9.{g}", "packet_count",
        "sampled_target_ports", (161, 162, 163),
    ),
]

SEVERITIES = {
    "SEC-DNS-TUNNEL-001": ThreatSeverity.CRITICAL,
    "SEC-EXFIL-001": ThreatSeverity.CRITICAL,
    "SEC-FAILED-TCP-001": ThreatSeverity.MEDIUM,
    "SEC-UDP-FLOOD-001": ThreatSeverity.MEDIUM,
}

every_rule = pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.rule_id)


@every_rule
def test_fires_exactly_at_the_threshold(attack: Attack):
    assert attack.findings(attack.packets(attack.threshold - 1)) == []
    assert len(attack.findings(attack.packets(attack.threshold))) == 1


@every_rule
def test_finding_carries_complete_evidence(attack: Attack):
    [finding] = attack.findings(attack.packets(attack.threshold))

    assert (finding.source, finding.destination) == (attack.source(1), attack.destination(1))
    assert finding.evidence[attack.count_key] == attack.threshold
    assert finding.evidence["time_window_seconds"] == attack.window
    assert finding.timestamp == finding.evidence["first_seen_epoch"] == T0
    assert finding.evidence["last_seen_epoch"] == pytest.approx(T0 + (attack.threshold - 1) * 0.001, abs=1e-5)
    if attack.sample_key:
        assert tuple(finding.evidence[attack.sample_key]) == attack.samples
    assert finding.severity is SEVERITIES.get(attack.rule_id, ThreatSeverity.HIGH)
    assert finding.title
    # Açıklama tek başına okunur: kim ve hangi pencerede sorusunu yanıtlamalı.
    assert (attack.destination(1) or attack.source(1)) in finding.description
    assert f"{attack.window} saniye" in finding.description


@every_rule
def test_quiet_group_does_not_hide_the_next_attacker(attack: Attack):
    """Eşik altı ilk grupta taramayı bırakmak, sonraki gerçek saldırıyı gizlerdi."""
    packets = attack.packets(attack.threshold - 1, group=1) + attack.packets(attack.threshold, group=2, start=T0 + 1)

    [finding] = attack.findings(packets)

    assert (finding.source, finding.destination) == (attack.source(2), attack.destination(2))


@every_rule
def test_each_wave_is_counted_from_zero(attack: Attack):
    """İkinci dalga, birincinin artığıyla eşiği aşmamalı; kendi başına aşıyorsa görülmeli."""
    first = attack.packets(attack.threshold)
    later = T0 + attack.window * 3

    # Yeni dalga yeni kaynak portları kullanır: aynı 4'lüdeki tekrar SYN, bilinçli
    # olarak yeniden iletim sayılır (bkz. connections.collect_failed_syns).
    second = [
        replace(p, src_port=p.src_port + 5000) if p.src_port else p
        for p in attack.packets(attack.threshold, start=later)
    ]

    small = attack.findings(first + second[:-1])
    large = attack.findings(first + second)

    assert [f.timestamp for f in small] == [T0]
    assert [f.timestamp for f in large] == [T0, later]
    assert [f.evidence[attack.count_key] for f in large] == [attack.threshold] * 2


@every_rule
def test_window_end_is_exclusive(attack: Attack):
    *body, last = attack.packets(attack.threshold, step=0)

    assert attack.findings([*body, replace(last, epoch_time=T0 + attack.window)]) == []
    assert len(attack.findings([*body, replace(last, epoch_time=T0 + attack.window - 0.01)])) == 1


@every_rule
def test_packet_without_a_valid_time_is_not_counted(attack: Attack):
    """0.0 "zaman okunamadı" demektir; bir pencereye ait sayılamaz."""
    *body, last = attack.packets(attack.threshold)

    assert attack.findings([*body, replace(last, epoch_time=0.0)]) == []


@every_rule
def test_unrelated_and_incomplete_packets_do_not_stop_the_scan(attack: Attack):
    """Adressiz (ARP vb.) ya da ilgisiz bir paketten sonra da taramaya devam edilmeli."""
    noise = _packet("192.168.3.3", "192.168.3.4", 40000, 123, transport_protocol="UDP", tcp_flags=None)
    before = [replace(noise, src_ip=None, dst_ip=None), replace(noise, dst_ip=None), noise]

    assert len(attack.findings(before + attack.packets(attack.threshold))) == 1


# --- Alan adı bulgularının kanıtı ---


def _query(name: str, offset: float, **overrides) -> PacketInfo:
    fields = {
        "epoch_time": T0 + offset, "transport_protocol": "UDP", "tcp_flags": None,
        "application_protocol": "DNS", "dns_query_name": name, "dns_query_type": "A",
    }
    return _packet("192.168.1.5", "192.168.1.250", 40000, 53, **(fields | overrides))


def _only(packets: list[PacketInfo], rule_id: str) -> ThreatFinding:
    [finding] = [f for f in ThreatDetector().detect(packets) if f.rule_id == rule_id]
    return finding


def test_long_domain_evidence_points_at_the_first_query():
    limit = config.LONG_DOMAIN_LENGTH
    long_name = "Uzun." * 9 + "ad.com"  # 51 karakter
    at_limit = "kisa." * 8 + "deneme.com"  # tam 50: eşik "üzeri"dir
    assert (len(long_name), len(at_limit)) == (limit + 1, limit)

    finding = _only([_query(at_limit, 0), _query(long_name, 9), _query(long_name, 3)], "SEC-LONG-DOMAIN-001")

    assert finding.evidence["domains"] == [
        {"domain": long_name, "length": limit + 1, "src_ip": "192.168.1.5", "timestamp": T0 + 3}
    ]
    assert (finding.source, finding.timestamp) == ("192.168.1.5", T0 + 3)


def test_dga_evidence_points_at_the_first_query():
    name = "www.X3k9q7z2m5w8t4.com"

    finding = _only([_query(name, 9), _query(name, 3), _query(name, 0, epoch_time=0.0)], "SEC-DGA-001")

    # 14 karakterin hepsi farklı: entropi log2(14) = 3,81
    assert finding.evidence["domains"] == [
        {"domain": name, "label": "x3k9q7z2m5w8t4", "entropy": 3.81, "src_ip": "192.168.1.5", "timestamp": T0 + 3}
    ]
    assert (finding.source, finding.timestamp) == ("192.168.1.5", T0 + 3)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("yazici.local", True), ("Yazici.LOCAL.", True), ("4.3.2.1.in-addr.arpa", True),
        ("gizliveri123.1.in-addr.arpa", False), ("1.gizliveri123.in-addr.arpa", False), ("local.kotu.com", False),
    ],
)
def test_infrastructure_names_cannot_be_borrowed_to_hide_data(name: str, expected: bool):
    assert dns_names.is_infrastructure_name(name) is expected


# --- Akış yönü ---


def test_capture_starting_at_the_syn_ack_still_finds_the_initiator():
    reply = _packet("192.168.9.9", "192.168.1.5", 443, 50000, tcp_flags="SA")

    assert list(collect_flow_initiators([reply]).values()) == [("192.168.1.5", 50000)]


def test_answered_connection_is_recognised_after_unrelated_udp():
    udp = _packet("192.168.3.3", "192.168.3.4", 40000, 123, transport_protocol="UDP", tcp_flags=None)
    syn = _packet("192.168.1.5", "192.168.9.9", 50000, 443)
    answer = _packet("192.168.9.9", "192.168.1.5", 443, 50000, tcp_flags="SA", epoch_time=T0 + 0.1)

    assert collect_failed_syns([udp, syn]) == [syn]
    assert collect_failed_syns([udp, syn, answer]) == []


# --- Tehdit istihbaratı önceliği ---


def test_volume_of_an_ip_is_the_sum_of_its_packets():
    packets = [
        _packet("192.168.1.5", "8.8.8.8", 1, 2, length=100), _packet("8.8.8.8", "192.168.1.5", 2, 1, length=50),
        _packet("192.168.1.5", "9.9.9.9", 1, 2, length=120), _packet("bozuk", "224.0.0.251", 1, 2, length=9),
    ]

    assert analysis._public_ip_bytes(packets) == {"8.8.8.8": 150, "9.9.9.9": 120}


def test_worst_finding_of_an_ip_decides_its_priority():
    high, low = (
        ThreatFinding("SEC-X", "t", severity, "d", {}, "8.8.8.8")
        for severity in (ThreatSeverity.HIGH, ThreatSeverity.LOW)
    )
    other = ThreatFinding("SEC-X", "t", ThreatSeverity.MEDIUM, "d", {}, "9.9.9.9")

    assert analysis._prioritize_ips({"9.9.9.9": 900, "8.8.8.8": 1}, [high, low, other]) == ["8.8.8.8", "9.9.9.9"]


# --- Rastgele alan adı (DGA) ölçütleri: her biri tek başına ---


@pytest.fixture
def only_criterion(monkeypatch):
    """Üç yapısal ölçütten yalnız istenenini açık bırakır."""
    def apply(**kept):
        off = {"DGA_MAX_VOWEL_RATIO": 0.0, "DGA_MIN_CONSONANT_RUN": 99, "DGA_MIN_RARE_PAIRS": 99}
        for name, value in (off | kept).items():
            monkeypatch.setattr(config, name, value)
    return apply


def test_dga_low_vowel_ratio_alone_is_enough(only_criterion):
    only_criterion(DGA_MAX_VOWEL_RATIO=0.20)

    assert dns_names.looks_generated("bcdafghklmnpre")  # 2/14 ünlü
    assert not dns_names.looks_generated("abecidofughalenimor")  # 9/19 ünlü


def test_dga_consonant_run_alone_is_enough(only_criterion):
    only_criterion(DGA_MIN_CONSONANT_RUN=6)

    assert dns_names.looks_generated("aebcdfghioutamen")  # "bcdfgh": 6
    assert not dns_names.looks_generated("aebcdfgioutamenh")  # "bcdfg": 5


def test_dga_rare_pairs_alone_are_enough(only_criterion):
    only_criterion(DGA_MIN_RARE_PAIRS=3)

    assert dns_names.looks_generated("axkeqzivjoumentar")  # xk, qz, vj
    assert not dns_names.looks_generated("axkeqzivoumentard")  # xk, qz


# --- IPv6 sızdırma yönü ---


INSIDE, OUTSIDE = "2a02:1::10", "2606:4700::1111"


@pytest.mark.parametrize(
    ("src", "dst", "expected"),
    [
        (INSIDE, OUTSIDE, True),
        (INSIDE, "2a02:1::20", False),  # aynı /64: yerel trafik
        (INSIDE, "ff0e::1", False),  # multicast
        ("fd00::1", OUTSIDE, False),  # genel olmayan kaynak: diğer ölçütün işi
        ("192.168.1.5", "93.184.216.34", False),
        ("bozuk", OUTSIDE, False),
    ],
)
def test_ipv6_egress_direction(src: str, dst: str, expected: bool):
    packet = _packet(src, dst, 50000, 443)

    assert exfiltration._is_inferred_ipv6_egress(packet, collect_flow_initiators([packet])) is expected


def test_ipv6_download_is_not_blamed_on_the_server():
    """Akışı istemci başlattı; veriyi gönderen sunucu "sızdıran" sayılmaz."""
    request, reply = _packet(INSIDE, OUTSIDE, 50000, 443), _packet(OUTSIDE, INSIDE, 443, 50000, tcp_flags="A")

    assert not exfiltration._is_inferred_ipv6_egress(reply, collect_flow_initiators([request, reply]))


# --- Risk özeti ve uzlaşı ---


@pytest.mark.parametrize(
    ("score", "position"),
    [(0, 0), (1, 1), (5, 25), (10, 38), (15, 50), (29, 73), (30, 75), (75, 88), (120, 100), (9000, 100)],
)
def test_risk_bar_position_follows_the_level_bands(score: int, position: int):
    assert risk._compute_risk_bar_position(score) == position


def test_long_attack_does_not_inflate_the_risk_score():
    """Skor saldırının süresini değil ağırlığını ölçmeli; bulgu sayısı ise ham kalır."""
    finding = ThreatFinding("SEC-X", "t", ThreatSeverity.MEDIUM, "d", {"target_port": 22}, "10.0.0.1", "10.0.0.2")

    summary = risk.compute_risk_summary([replace(finding, timestamp=float(i)) for i in range(78)])

    assert (summary.total_findings, summary.severity_counts["MEDIUM"], summary.risk_score) == (78, 78, 5)
    assert summary.risk_level == "ORTA"


@pytest.mark.parametrize(
    "other",
    [
        {"rule_id": "SEC-Y"}, {"source": "10.0.0.9"}, {"destination": "10.0.0.9"},
        {"severity": ThreatSeverity.HIGH}, {"evidence": {"target_port": 23}}, {"evidence": {"base_domain": "a.com"}},
    ],
)
def test_different_events_all_count_towards_the_score(other):
    finding = ThreatFinding("SEC-X", "t", ThreatSeverity.MEDIUM, "d", {"target_port": 22}, "10.0.0.1", "10.0.0.2")

    assert risk.compute_risk_summary([finding, finding, replace(finding, **other)]).risk_score in (10, 20)


def test_smallest_nonzero_score_is_suspicious_not_clean():
    result = NormalizedIOCResult("VirusTotal", "8.8.8.8", False, 1, (), None, _utc_now(), None, None, None)

    [summary] = summarize_threat_intel({"8.8.8.8": [result]})

    assert summary.consensus_label == CONSENSUS_SUSPICIOUS
    assert "VirusTotal: 1" in summary.consensus_detail
