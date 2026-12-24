# tests/test_exposed_services.py
"""Dışarıya açık servis kuralları: SEC-EXPOSED-DB-001 ve SEC-EXPOSED-REMOTE-001."""
import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
OUTSIDE, INSIDE = "93.184.216.34", "10.0.0.5"
DB, REMOTE = "SEC-EXPOSED-DB-001", "SEC-EXPOSED-REMOTE-001"
BOTH_RULES = pytest.mark.parametrize(("rule", "port"), [(DB, 3306), (REMOTE, 3389)])


def _packet(offset, src, sport, dst, dport, flags, length=60, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": length, "src_port": sport, "dst_port": dport, "tcp_flags": flags,
    }
    return PacketInfo(**(fields | overrides))


def _connection(
    port, *, src=OUTSIDE, dst=INSIDE, start=0.0, sport=40000, handshake=True, client=True, server=True, **overrides
) -> list[PacketInfo]:
    """60 baytlık el sıkışma, 100 baytlık istek, 500 baytlık yanıt, 60 baytlık kapanış."""
    there, back = (src, sport, dst, port), (dst, port, src, sport)
    packets = []
    if handshake:
        packets += [
            _packet(start, *there, "S", **overrides), _packet(start + 0.1, *back, "SA", **overrides),
            _packet(start + 0.2, *there, "A", **overrides),
        ]
    if client:
        packets.append(_packet(start + 0.3, *there, "PA", 100, **overrides))
    if server:
        packets.append(_packet(start + 0.4, *back, "PA", 500, **overrides))
    return [*packets, _packet(start + 0.5, *there, "FA", **overrides)]


def _findings(packets, rule) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule]


@pytest.mark.parametrize(
    ("rule", "port"),
    [(DB, p) for p in (3306, 1433, 5432, 1521, 27017, 6379, 9200, 5984, 9042, 11211)]
    + [(REMOTE, p) for p in (3389, 445, 139, 5985, 5986, 5900, 5901)],
)
def test_single_answered_connection_from_outside_is_reported(rule, port):
    packets = _connection(port)

    assert len(_findings(packets, rule)) == 1
    assert _findings(packets, REMOTE if rule == DB else DB) == []


@pytest.mark.parametrize("port", [22, 80, 443, 8080])
def test_other_services_are_silent(port):
    assert _findings(_connection(port), DB) == _findings(_connection(port), REMOTE) == []


@pytest.mark.parametrize(
    ("rule", "port", "severity"), [(DB, 6379, ThreatSeverity.HIGH), (REMOTE, 445, ThreatSeverity.MEDIUM)]
)
def test_finding_carries_full_evidence(rule, port, severity):
    [finding] = _findings([*_connection(port), *_connection(port, start=100, sport=40001)], rule)

    assert finding.severity == severity
    assert (finding.source, finding.destination, finding.timestamp) == (OUTSIDE, INSIDE, T0)
    assert finding.evidence == {
        "connection_count": 2, "sampled_ports": [port], "total_bytes": 1680, "service_sent_bytes": 1120,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + 100.5,
    }
    assert f"port {port}" in finding.description


def test_last_seen_is_the_latest_end_not_the_last_started():
    """Uzun süren ilk bağlantı, sonradan açılıp hemen kapananın gerisinde bitmeyebilir."""
    long_one = [*_connection(3389)[:-1], _packet(900, OUTSIDE, 40000, INSIDE, 3389, "FA")]
    [finding] = _findings([*long_one, *_connection(3389, start=100, sport=40001)], REMOTE)

    assert finding.evidence["last_seen_epoch"] == T0 + 900


def test_same_pair_on_several_ports_is_one_finding():
    packets = [p for i, port in enumerate((6379, 3306, 5432)) for p in _connection(port, start=i, sport=40000 + i)]
    [finding] = _findings(packets, DB)

    assert finding.evidence["sampled_ports"] == [3306, 5432, 6379]
    assert finding.evidence["connection_count"] == 3


@BOTH_RULES
def test_each_source_and_target_gets_its_own_finding(rule, port):
    packets = [
        *_connection(port),
        *_connection(port, src="93.184.216.35", start=1),
        *_connection(port, dst="10.0.0.6", start=2),
    ]

    assert [(f.source, f.destination) for f in _findings(packets, rule)] == [
        (OUTSIDE, INSIDE), ("93.184.216.35", INSIDE), (OUTSIDE, "10.0.0.6"),
    ]


@BOTH_RULES
def test_silent_connection_does_not_hide_or_join_the_next(rule, port):
    """Taramada kurulup kapatılan bağlantı sayılmaz ama arkasından gelen gerçek bağlantı görülür."""
    packets = [*_connection(port, client=False, server=False), *_connection(port, start=5, sport=40001)]
    [finding] = _findings(packets, rule)

    assert finding.evidence["connection_count"] == 1
    assert finding.timestamp == T0 + 5


@BOTH_RULES
def test_connect_scan_without_data_is_silent(rule, port):
    assert _findings(_connection(port, client=False, server=False), rule) == []


@BOTH_RULES
def test_request_the_service_never_answers_is_silent(rule, port):
    assert _findings(_connection(port, server=False), rule) == []


def test_greeting_alone_is_enough_for_database_but_not_for_remote_access():
    assert len(_findings(_connection(3306, client=False), DB)) == 1
    assert _findings(_connection(5900, client=False), REMOTE) == []


@BOTH_RULES
def test_refused_or_unanswered_attempts_are_silent(rule, port):
    syn = _packet(0, OUTSIDE, 40000, INSIDE, port, "S")
    reset = _packet(0.1, INSIDE, port, OUTSIDE, 40000, "RA")

    assert _findings([syn], rule) == _findings([syn, reset], rule) == []


@BOTH_RULES
@pytest.mark.parametrize(
    ("src", "dst"),
    [
        ("10.0.0.9", INSIDE),  # iç ağdaki olağan kullanım
        ("192.168.7.9", INSIDE),  # başka bir iç ağdan
        (INSIDE, OUTSIDE),  # iç makine istemci, servis internette
        ("147.32.84.165", "147.32.84.171"),  # içeride genel adres kullanan kurum
        ("147.32.84.165", "222.189.228.111"),  # aynı kurumdan internete çıkan istemci
    ],
)
def test_ordinary_directions_are_silent(rule, port, src, dst):
    assert _findings(_connection(port, src=src, dst=dst), rule) == []


@BOTH_RULES
def test_capture_starting_mid_connection_is_silent(rule, port):
    """Kaydın ortasında başlayan bağlantıda kimin istemci olduğu bir tahmindir."""
    assert _findings(_connection(port, handshake=False), rule) == []


@BOTH_RULES
def test_internal_client_using_the_port_as_its_own_is_silent(rule, port):
    """İç istemcinin geçici portu izlenen bir port olabilir; servis karşı taraftadır."""
    packets = _connection(443, src=INSIDE, dst=OUTSIDE, sport=port)

    assert _findings(packets, rule) == _findings(packets[1:], rule) == _findings(packets[3:], rule) == []


@BOTH_RULES
def test_ipv6_is_covered(rule, port):
    outside, inside = "2606:2800:220:1::1", "fd00::5"

    assert len(_findings(_connection(port, src=outside, dst=inside), rule)) == 1
    assert _findings(_connection(port, src="fd00::9", dst=inside), rule) == []


@BOTH_RULES
def test_packets_without_time_or_address_are_ignored(rule, port):
    assert _findings(_connection(port, epoch_time=0.0), rule) == []
    broken = _packet(0, None or "", 40000, INSIDE, port, "PA", src_ip=None, src_port=None, tcp_flags=None)
    assert len(_findings([broken, *_connection(port)], rule)) == 1


def test_udp_on_the_same_port_is_silent():
    packets = _connection(11211, transport_protocol="UDP", tcp_flags=None)

    assert _findings(packets, DB) == []


def test_port_lists_do_not_overlap():
    """Aynı bağlantı iki kuraldan birden raporlanmamalıdır."""
    assert not set(config.EXPOSED_DATABASE_PORTS) & set(config.EXPOSED_REMOTE_PORTS)
