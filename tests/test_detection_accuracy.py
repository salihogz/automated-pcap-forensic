# tests/test_detection_accuracy.py
"""
Tespit doğruluğu regresyonları: her test, gerçekten yaşanmış bir yanlış pozitifi
ya da kaçırılmış saldırıyı sabitler.
"""
import random
import string

import pytest

import modules.presentation as presentation
import modules.risk as risk
from modules.intel_findings import build_intel_findings
from modules.models import PacketInfo, ThreatSeverity
from modules.rules import dns_names
from modules.threat_detector import ThreatDetector
from modules.threat_intel import NormalizedIOCResult, _utc_now

T0 = 1_700_000_000.0
CLIENT, RESOLVER = "192.168.1.10", "192.168.1.1"


def _packet(offset=0.0, src=CLIENT, dst="192.168.1.20", sport=50000, dport=80, **overrides):
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst,
        "is_ipv6": ":" in src, "network_protocol": "IPv6" if ":" in src else "IPv4",
        "transport_protocol": "TCP", "application_protocol": None, "length": 100,
        "src_port": sport, "dst_port": dport, "tcp_flags": None,
    }
    return PacketInfo(**(fields | overrides))


def _dns(offset, name, qtype="A", response=False, **overrides):
    src, dst, sport, dport = (
        (RESOLVER, CLIENT, 53, 40000) if response else (CLIENT, RESOLVER, 40000, 53)
    )
    return _packet(
        offset, src, dst, sport, dport, transport_protocol="UDP", application_protocol="DNS",
        dns_query_name=name, dns_query_type=qtype, dns_is_response=response, **overrides,
    )


def _rules(packets):
    return {(f.rule_id, f.source) for f in ThreatDetector().detect(packets)}


def _findings(packets, rule_id):
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule_id]


# --- DNS tünelleme ---


@pytest.mark.parametrize(
    "names",
    [
        ["api.github.com"] * 60,
        [f"{i}.1.168.192.in-addr.arpa" for i in range(60)],
        [f"{i:x}." + "0." * 30 + "ip6.arpa" for i in range(16)] * 4,
        ["_googlecast._tcp.local"] * 60,
        [f"img{i}.cdn-site.com" for i in range(60)],
        [f"{i}.2.0.192.zen.spamhaus.org" for i in range(60)],
    ],
    ids=["tekrar", "ptr", "ptr6", "mdns", "cdn", "rbl"],
)
def test_ordinary_dns_volume_is_silent(names):
    packets = [_dns(i * 0.5, name) for i, name in enumerate(names)]
    assert _rules(packets) == set()


def test_tunnel_blames_client_once_not_the_resolver():
    names = [f"{i:02d}{'ab' * 12}.evil.com" for i in range(40)]
    packets = [_dns(i, n) for i, n in enumerate(names)]
    packets += [_dns(i + 0.1, n, response=True) for i, n in enumerate(names)]
    findings = _findings(packets, "SEC-DNS-TUNNEL-001")
    assert [(f.source, f.severity) for f in findings] == [(CLIENT, ThreatSeverity.CRITICAL)]
    assert findings[0].evidence["query_count"] == 40


def test_tunnel_seen_only_through_responses_still_names_client():
    packets = [_dns(i, f"{i:02d}{'ab' * 12}.evil.com", response=True) for i in range(40)]
    assert {f.source for f in _findings(packets, "SEC-DNS-TUNNEL-001")} == {CLIENT}


def test_reverse_zone_abused_for_data_is_not_exempt():
    packets = [_dns(i, f"{i:02d}{'ab' * 12}.1.in-addr.arpa", "TXT") for i in range(40)]
    assert _findings(packets, "SEC-DNS-TUNNEL-001")


def test_repeated_txt_polling_of_one_name_is_high():
    packets = [_dns(i, "cmd.evil.com", "TXT") for i in range(40)]
    assert [f.severity for f in _findings(packets, "SEC-DNS-TUNNEL-001")] == [ThreatSeverity.HIGH]


# --- DGA ---


@pytest.mark.parametrize(
    "domain",
    ["stackoverflow.com", "googletagmanager.com", "cloudflareinsights.com", "www.microsoftonline.com",
     "StAcKoVeRfLoW.CoM", "xn--80ak6aa92e.com"],
)
def test_real_domains_are_not_dga(domain):
    assert not _findings([_dns(0, domain)], "SEC-DGA-001")


def test_dga_behind_www_is_detected_and_escalates_with_count():
    names = ["www.xk3j9q7zv2mwp8.com", "a9f3c1e7b2d84f60.net", "kqxvzptbnjwlmfr.org"]
    assert [f.severity for f in _findings([_dns(0, names[0])], "SEC-DGA-001")] == [ThreatSeverity.MEDIUM]
    packets = [_dns(i, n) for i, n in enumerate(names)]
    assert [f.severity for f in _findings(packets, "SEC-DGA-001")] == [ThreatSeverity.HIGH]


def test_random_cdn_subdomain_does_not_raise_risk():
    findings = ThreatDetector().detect([_dns(0, "d3a7k9x2qbz8mf.cloudfront.net")])
    assert [(f.rule_id, f.severity) for f in findings] == [("SEC-DGA-002", ThreatSeverity.INFO)]
    assert risk.compute_risk_summary(findings).risk_level == "TEMİZ"


def test_dga_heuristic_catches_most_mixed_random_labels():
    rng = random.Random(3)
    alphabet = string.ascii_lowercase + string.digits
    labels = ["".join(rng.choices(alphabet, k=16)) for _ in range(500)]
    assert sum(map(dns_names.looks_generated, labels)) >= 450


# --- TCP / ICMP ---


def test_ecn_syn_flood_and_scan_are_visible():
    flood = [_packet(i * 0.001, sport=1024 + i, tcp_flags="SEC") for i in range(600)]
    assert _findings(flood, "SEC-SYN-FLOOD-001")
    scan = [_packet(i * 0.1, dport=i + 1, tcp_flags="SEC") for i in range(30)]
    assert _findings(scan, "SEC-SYN-SCAN-001")


def test_syn_ack_is_not_counted_as_syn():
    packets = [_packet(i * 0.001, sport=1024 + i, tcp_flags="SA") for i in range(600)]
    assert not _findings(packets, "SEC-SYN-FLOOD-001")


def test_host_sweep_counts_only_unanswered_hosts():
    sweep = [
        _packet(i * 0.1, dst=f"192.168.2.{i + 1}", sport=50000 + i, dport=445, tcp_flags="S")
        for i in range(40)
    ]
    findings = _findings(sweep, "SEC-HOST-SWEEP-001")
    assert [(f.source, f.evidence["target_port"]) for f in findings] == [(CLIENT, 445)]

    answers = [
        _packet(i * 0.1 + 0.02, src=f"192.168.2.{i + 1}", dst=CLIENT, sport=445, dport=50000 + i, tcp_flags="SA")
        for i in range(40)
    ]
    assert not _findings(sweep + answers, "SEC-HOST-SWEEP-001")


def test_one_way_capture_treats_client_ack_as_established():
    packets = []
    for i in range(40):
        flow = {"dst": f"93.184.216.{i + 1}", "sport": 50000 + i, "dport": 443}
        packets += [_packet(i * 0.1, tcp_flags="S", **flow), _packet(i * 0.1 + 0.03, tcp_flags="A", **flow)]
        packets.append(_packet(i * 0.1 + 0.04, tcp_flags="PA", **flow))
    assert _rules(packets) == set()


def test_scanner_cannot_hide_behind_its_own_acks():
    """Her SYN'in ardına ACK ekleyen tarayıcı bağlantıyı kurulmuş gösteremez."""
    packets = []
    for i in range(40):
        flow = {"dst": f"10.0.0.{i + 1}", "sport": 50000 + i, "dport": 445}
        packets += [_packet(i * 0.1, tcp_flags="S", **flow), _packet(i * 0.1 + 0.03, tcp_flags="A", **flow)]
    assert _findings(packets, "SEC-HOST-SWEEP-001")
    # Kurban RST gönderiyorsa kayıt tek yönlü değildir; ek paket de işe yaramaz.
    refused = []
    for i in range(40):
        there = {"dst": "10.0.0.9", "sport": 50000 + i, "dport": 8000}
        refused += [_packet(i + d, tcp_flags=f, **there) for d, f in ((0, "S"), (0.1, "A"), (0.2, "A"))]
        refused.append(_packet(i + 0.3, src="10.0.0.9", dst=CLIENT, sport=8000, dport=50000 + i, tcp_flags="RA"))
    assert _findings(refused, "SEC-FAILED-TCP-001")


def test_server_answering_low_port_nat_clients_is_not_a_scanner():
    packets = []
    for i in range(30):
        port = 10000 + i
        packets.append(_packet(i, src="203.0.113.9", dst=CLIENT, sport=port, dport=443, tcp_flags="S"))
        packets.append(_packet(i + 0.01, src=CLIENT, dst="203.0.113.9", sport=443, dport=port, tcp_flags="SA"))
        packets.append(_packet(i + 0.02, src=CLIENT, dst="203.0.113.9", sport=443, dport=port, tcp_flags="PA"))
    assert CLIENT not in {f.source for f in _findings(packets, "SEC-PORT-SCAN-001")}


def _icmp(offset, src, dst, icmp_type, protocol="ICMP"):
    return _packet(offset, src, dst, None, None, transport_protocol=protocol, icmp_type=icmp_type)


def test_icmp_flood_does_not_blame_the_replying_victim():
    packets = [_icmp(i * 0.01, CLIENT, RESOLVER, 8) for i in range(450)]
    packets += [_icmp(i * 0.01, RESOLVER, CLIENT, 0) for i in range(450)]
    assert {f.source for f in _findings(packets, "SEC-ICMP-FLOOD-001")} == {CLIENT}


def test_unsolicited_replies_and_icmpv6_floods_are_detected():
    assert _findings([_icmp(i * 0.01, RESOLVER, CLIENT, 0) for i in range(450)], "SEC-ICMP-FLOOD-001")
    v6 = [_icmp(i * 0.01, "fe80::1", "fe80::2", 128, "ICMPv6") for i in range(450)]
    assert _findings(v6, "SEC-ICMP-FLOOD-001")


def test_path_monitoring_is_not_an_icmp_flood():
    """`mtr` 30 durağın her birine saniyede bir ping atar."""
    probes = [_icmp(second + hop * 0.03, CLIENT, RESOLVER, 8) for second in range(60) for hop in range(30)]
    assert not _findings(probes, "SEC-ICMP-FLOOD-001")


def test_icmp_errors_count_only_when_the_target_did_not_cause_them():
    gateway = "192.168.1.1"
    errors = [_icmp(i * 0.01, gateway, CLIENT, 3) for i in range(450)]
    causes = [
        _packet(i * 0.01, src=CLIENT, dst=f"198.51.100.{i % 250}", dport=80, tcp_flags="S") for i in range(450)
    ]
    assert not _findings(errors + causes, "SEC-ICMP-FLOOD-001")
    assert _findings(errors + causes[:449], "SEC-ICMP-FLOOD-001")
    # Ölü adreslere atılan ping de hata doğurur; hedefin yanıtları ve hata mesajları doğurmaz.
    pings = [_icmp(i * 0.01, CLIENT, f"198.51.100.{i % 250}", 8) for i in range(450)]
    assert not _findings(errors + pings, "SEC-ICMP-FLOOD-001")
    for useless in (0, 3):
        answers = [_icmp(i * 0.01, CLIENT, f"198.51.100.{i % 250}", useless) for i in range(450)]
        assert _findings(errors + answers, "SEC-ICMP-FLOOD-001")
    # Elenen hata mesajları, aynı kaynaktan aynı anda gelen gerçek ping flood'unu gizlemez.
    echoes = [_icmp(i * 0.01, gateway, CLIENT, 8) for i in range(450)]
    findings = _findings(errors + causes + echoes, "SEC-ICMP-FLOOD-001")
    assert [f.evidence["packet_count"] for f in findings] == [450]


# --- IPv6 sızdırma ---


def _ipv6_transfer(src, dst, sport, dport, count=60):
    return [_packet(i, src, dst, sport, dport, tcp_flags="A", length=1024 * 1024) for i in range(count)]


def test_ipv6_upload_is_exfiltration_but_download_is_not():
    inside, outside = "2a02:ff0::10", "2606:4700::1"
    opening = [_packet(-1, inside, outside, 50000, 443, tcp_flags="S")]
    for port, severity in ((443, ThreatSeverity.MEDIUM), (4444, ThreatSeverity.HIGH)):
        syn = _packet(-1, inside, outside, 50000, port, tcp_flags="S")
        upload = _findings([syn, *_ipv6_transfer(inside, outside, 50000, port)], "SEC-EXFIL-001")
        assert [(f.source, f.severity) for f in upload] == [(inside, severity)]
    assert not _findings(opening + _ipv6_transfer(outside, inside, 443, 50000), "SEC-EXFIL-001")


def test_ipv6_transfer_inside_one_subnet_is_not_exfiltration():
    assert not _findings(_ipv6_transfer("2a02:ff0::10", "2a02:ff0::20", 50000, 445), "SEC-EXFIL-001")


# --- Threat Intelligence -> risk ---


def _verdict(source, malicious, score):
    return NormalizedIOCResult(source, "93.184.216.34", malicious, score, (), None, _utc_now(), None, None, None)


@pytest.mark.parametrize(
    ("verdicts", "expected"),
    [
        ([True, True], [ThreatSeverity.HIGH]),
        ([True, None], [ThreatSeverity.MEDIUM]),
        ([True, False], [ThreatSeverity.MEDIUM]),
        ([True, True, False], [ThreatSeverity.MEDIUM]),
        ([False, None], []),
    ],
)
def test_malicious_ip_reaches_risk_level(verdicts, expected):
    intel = {"93.184.216.34": [_verdict(f"P{i}", v, 9 if v else 0) for i, v in enumerate(verdicts)]}
    findings = build_intel_findings(intel, [_packet(5, dst="93.184.216.34"), _packet(2, dst="93.184.216.34")])
    assert [f.severity for f in findings] == expected
    if findings:
        assert findings[0].timestamp == T0 + 2
        assert findings[0].evidence["contacted_by"] == [CLIENT]
        assert findings[0].evidence["packet_count"] == 2
        assert set(findings[0].evidence) <= set(presentation.EVIDENCE_LABELS)


def test_every_rule_evidence_key_has_a_report_label():
    """Etiketsiz anahtar, raporda ham Python adıyla görünür."""
    packets = [_packet(i * 0.001, sport=1024 + i, tcp_flags="S") for i in range(600)]
    packets += [_packet(i * 0.1, dport=i + 1, tcp_flags="S") for i in range(30)]
    packets += [
        _packet(i * 0.1, dst=f"192.168.2.{i + 1}", dport=445, tcp_flags="S") for i in range(30)
    ]
    packets += [_dns(i, f"{i:02d}{'ab' * 25}.evil.com", "TXT") for i in range(40)]
    packets += [_dns(0, "xk3j9q7zv2mwp8.com"), _dns(0, "d3a7k9x2qbz8mf.cloudfront.net")]
    packets += [_icmp(i * 0.01, CLIENT, RESOLVER, 8) for i in range(450)]
    packets += [_packet(i, dst="8.8.8.8", length=1024 * 1024, tcp_flags="A") for i in range(60)]
    findings = ThreatDetector().detect(packets)
    assert len({f.rule_id for f in findings}) == 11
    missing = {key for f in findings for key in f.evidence} - set(presentation.EVIDENCE_LABELS)
    assert missing == set()


# --- Etiketli gerçek kayıtlarda (CTU, DNS tünel seti) görülen yanlış alarmlar ---


def test_binary_data_on_port_53_is_not_a_generated_domain():
    garbage = [
        "\x02vsg\x1aj;\\x87\\x92\\x9e",
        "9_\x17\\xda5\\xdb\\xcdx'\x18\x7f\\xac.\\x9b\x07\\x9f<",
        "\\xc3qz.\\xe7cl6lp\\xe3d",
        "grsm-57f376241d",  # noktasız yerel bilgisayar adı
    ]
    real = ["qoxggzj07tn8xhvemlzhncezfo0.stream", "lxtn0tttihy7lfixo1u12pi.bid", "bard8dg33cesoadoup3p.download"]

    assert _findings([_dns(i, n) for i, n in enumerate(garbage)], "SEC-DGA-001") == []

    [finding] = _findings([_dns(i, n) for i, n in enumerate(garbage + real)], "SEC-DGA-001")
    assert [entry["domain"] for entry in finding.evidence["domains"]] == real
    assert finding.severity is ThreatSeverity.HIGH


def _syn(offset, host, answered_at=None):
    sport = 50000 + int(offset * 10)
    packets = [_packet(offset, dst=host, sport=sport, dport=443, tcp_flags="S")]
    if answered_at is not None:
        packets.append(_packet(answered_at, src=host, dst=CLIENT, sport=443, dport=sport, tcp_flags="SA"))
    return packets


def test_short_internet_outage_is_not_a_host_sweep():
    """Kesinti sırasında yanıtsız kalan, sonra yanıt veren sunucular tarama değildir."""
    hosts = [f"203.0.113.{i}" for i in range(34)]
    outage = [p for i, host in enumerate(hosts) for p in _syn(i * 0.1, host, answered_at=i * 0.1 + 15)]
    assert _findings(outage, "SEC-HOST-SWEEP-001") == []


def test_sweep_that_finds_a_few_live_hosts_is_still_reported():
    dead = [p for i in range(20) for p in _syn(i, f"203.0.113.{i}")]
    live = [p for i in range(20, 25) for p in _syn(i, f"203.0.113.{i}", answered_at=i + 0.1)]

    [finding] = _findings(dead + live, "SEC-HOST-SWEEP-001")
    assert finding.evidence["distinct_host_count"] == 20


# --- UDP flood: hacim değil, YANITSIZ hacim ---


def _udp(offset, src, dst, sport=40000, dport=9000, **overrides):
    return _packet(offset, src, dst, sport, dport, transport_protocol="UDP", **overrides)


def _udp_flood(count=1200, reply_every=0, **overrides):
    """`CLIENT` hedefine `count` paket; her `reply_every` pakette bir yanıt."""
    packets = [_udp(i * 0.005, "203.0.113.7", CLIENT, **overrides) for i in range(count)]
    if reply_every:
        packets += [_udp(i * 0.005, CLIENT, "203.0.113.7", 9000, 40000) for i in range(0, count, reply_every)]
    return packets


def test_udp_flood_with_portless_fragments_is_reported():
    """Büyük UDP paketlerinin ilk olmayan parçalarında port yoktur ama flood'a dahildirler."""
    whole = [_udp(i * 0.01, "203.0.113.7", CLIENT, dport=161) for i in range(600)]
    fragments = [_udp(i * 0.01, "203.0.113.7", CLIENT, sport=None, dport=None) for i in range(600)]

    [finding] = _findings(whole + fragments, "SEC-UDP-FLOOD-001")

    assert (finding.source, finding.destination) == ("203.0.113.7", CLIENT)
    assert finding.evidence["packet_count"] == 1200
    assert finding.evidence["total_bytes"] == 1200 * 100
    assert finding.evidence["sampled_target_ports"] == [161]
    assert finding.evidence["reply_count"] == 0


def test_spoofed_udp_flood_is_grouped_by_target():
    packets = [_udp(i * 0.005, f"203.0.{i // 250}.{i % 250}", CLIENT) for i in range(1200)]

    [finding] = _findings(packets, "SEC-UDP-FLOOD-001")

    assert finding.source == "VARIOUS"
    assert finding.evidence["distinct_source_count"] == 1200


@pytest.mark.parametrize(("reply_every", "reported"), [(1, False), (10, False), (49, False), (60, True)])
def test_answered_udp_volume_is_not_a_flood(reply_every, reported):
    """DNS (1:1) ve QUIC indirmesi (~10:1) yanıtlıdır; tek tük yanıt flood'u gizlemez."""
    assert bool(_findings(_udp_flood(reply_every=reply_every), "SEC-UDP-FLOOD-001")) is reported


def test_replies_to_someone_else_do_not_hide_a_udp_flood():
    """Hedefin başka biriyle konuşması saldırgana verilmiş yanıt değildir."""
    other = [_udp(i * 0.05, CLIENT, "198.51.100.9") for i in range(120)]
    late = [_udp(60 + i * 0.05, CLIENT, "203.0.113.7") for i in range(120)]
    early = [_udp(-60 + i * 0.05, CLIENT, "203.0.113.7") for i in range(120)]

    [finding] = _findings(_udp_flood() + other + late + early, "SEC-UDP-FLOOD-001")

    assert finding.evidence["reply_count"] == 0


def test_udp_flood_after_ordinary_busy_traffic_is_reported():
    """Yanıtlı bir pencere yalnız kendini aklar; aynı hedefe sonradan gelen flood görülmeli."""
    flood = [_udp(60 + i * 0.005, "203.0.113.7", CLIENT) for i in range(1200)]

    [finding] = _findings(_udp_flood(reply_every=1) + flood, "SEC-UDP-FLOOD-001")

    assert finding.timestamp == T0 + 60


def test_out_of_order_replies_still_count():
    """Birleştirilmiş kayıtlarda paketler zaman sırasında olmayabilir."""
    earlier = [_udp(-60 + i * 0.05, CLIENT, "203.0.113.7") for i in range(400)]

    assert _findings(_udp_flood(reply_every=10) + earlier, "SEC-UDP-FLOOD-001") == []


@pytest.mark.parametrize("group", ["239.1.2.3", "ff02::fb", "255.255.255.255"])
def test_multicast_stream_is_not_a_udp_flood(group):
    source = "fe80::1" if ":" in group else "192.168.1.5"
    assert _findings([_udp(i * 0.005, source, group) for i in range(1200)], "SEC-UDP-FLOOD-001") == []


def test_unparsable_target_address_does_not_break_the_udp_flood_rule():
    assert _findings([_udp(i * 0.005, "203.0.113.7", "bozuk") for i in range(1200)], "SEC-UDP-FLOOD-001")


def _outage(count=25, *, dport=443, named=None, start=0.0) -> list[PacketInfo]:
    """Adları önceden çözülmüş `count` siteye, hiçbiri yanıtlanmayan bağlantılar."""
    named = count if named is None else named
    hosts = [f"93.184.216.{i + 1}" for i in range(count)]
    answers = [
        _packet(0, src="192.168.1.1", dst=CLIENT, sport=53, dport=40000 + i, transport_protocol="UDP", tcp_flags=None,
                dns_is_response=True, dns_query_name=f"site{i}.com", dns_answers=((host, f"site{i}.com"),))
        for i, host in enumerate(hosts[:named])
    ]
    return answers + [
        _packet(start + 10 + i * 0.5, dst=host, sport=50000 + i, dport=dport, tcp_flags="S")
        for i, host in enumerate(hosts)
    ]


def test_outage_towards_named_sites_is_only_low():
    """İnternet kesilince tarayıcının hiç yanıt vermemiş 25 sitesi HIGH tarama oluyordu (2. denetim T8)."""
    [finding] = _findings(_outage(), "SEC-HOST-SWEEP-001")

    assert finding.severity is ThreatSeverity.LOW
    assert "kesinti" in finding.description


@pytest.mark.parametrize("packets", [
    _outage(dport=445),  # ad çözmek iç hizmet taramasını örtmez
    _outage(40, named=20),  # adı sorulmamış 20 hedef tek başına eşiği aşıyor
    # O sırada başka bir genel sunucu yanıt veriyor: internet kesik değil.
    [*_outage(), _packet(15, src="93.184.217.1", dst=CLIENT, sport=443, dport=60000, tcp_flags="A")],
], ids=["445", "adsız hedefler", "internet açık"])
def test_sweep_that_only_looks_like_an_outage_stays_high(packets):
    assert [f.severity for f in _findings(packets, "SEC-HOST-SWEEP-001")] == [ThreatSeverity.HIGH]
