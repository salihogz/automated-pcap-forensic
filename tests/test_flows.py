# tests/test_flows.py
"""
Akış katmanı (`rules/flows.py`) ve onu kullanan iki kural: SEC-LOGIN-BURST-001
ve SEC-BEACON-001.
"""
import random
from dataclasses import replace

import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules import logins
from modules.rules.flows import Flow, build_flows
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER, OUTSIDE = "192.168.1.10", "192.168.1.20", "93.184.216.34"


def _packet(offset=0.0, src=CLIENT, dst=SERVER, sport=50000, dport=443, flags="A", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 100, "src_port": sport, "dst_port": dport, "tcp_flags": flags,
    }
    return PacketInfo(**(fields | overrides))


def _udp(offset=0.0, src=CLIENT, dst=SERVER, sport=50000, dport=53, **overrides) -> PacketInfo:
    return _packet(offset, src, dst, sport, dport, flags=None, transport_protocol="UDP", **overrides)


def _connection(offset, sport, src=CLIENT, dst=SERVER, dport=443, *, answered=True) -> list[PacketInfo]:
    """El sıkışma, istemciden 300 ve sunucudan 700 bayt veri, kapanış: 0,4 saniye."""
    there, back = (src, dst, sport, dport), (dst, src, dport, sport)
    if not answered:
        return [_packet(offset, *there, flags="S")]
    return [
        _packet(offset, *there, flags="S"),
        _packet(offset + 0.1, *back, flags="SA"),
        _packet(offset + 0.2, *there, flags="PA", length=200),
        _packet(offset + 0.3, *back, flags="PA", length=600),
        _packet(offset + 0.4, *back, flags="FA", length=0),
    ]


def _connections(offsets, **kwargs) -> list[PacketInfo]:
    return [p for i, offset in enumerate(offsets) for p in _connection(offset, 40000 + i, **kwargs)]


def _findings(packets, rule_id) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule_id]


# --- Akış kurma ---


@pytest.mark.parametrize(("src", "dst"), [(CLIENT, SERVER), (SERVER, CLIENT), ("2001:db8::1", "2001:db8::2")])
def test_connection_becomes_one_flow_with_both_directions(src, dst):
    [flow] = build_flows(_connection(0, 50000, src, dst))

    assert flow == Flow(
        "TCP", src, 50000, dst, 443, T0, T0 + 0.4, saw_start=True, established=True, closed=True,
        sent_packets=2, received_packets=3, sent_bytes=300, received_bytes=700,
    )
    assert flow.duration == pytest.approx(0.4, abs=1e-6)


def test_retransmitted_syn_is_one_attempt():
    """Yanıtsız SYN'in 1, 3, 7... saniyedeki tekrarları ayrı bağlantı değildir."""
    [flow] = build_flows([_packet(t, flags="S") for t in (0, 1, 3, 7, 15, 31, 63)])

    assert (flow.sent_packets, flow.established, flow.closed) == (7, False, False)


@pytest.mark.parametrize("close", ["FA", "R", "RA"])
def test_reused_port_after_close_is_a_new_flow(close):
    first = [_packet(0, flags="S"), _packet(0.1, SERVER, CLIENT, 443, 50000, "SA"), _packet(1, flags=close)]
    straggler = _packet(1.5, SERVER, CLIENT, 443, 50000)

    flows = build_flows([*first, straggler, _packet(2, flags="S")])

    assert [(f.first_seen, f.established, f.received_packets) for f in flows] == [(T0, True, 2), (T0 + 2, False, 0)]


def test_new_syn_after_long_silence_is_a_new_flow():
    limit = config.FLOW_TCP_IDLE_SECONDS

    assert len(build_flows([_packet(0, flags="S"), _packet(limit, flags="S")])) == 1
    assert len(build_flows([_packet(0, flags="S"), _packet(limit + 1, flags="S")])) == 2


def test_silent_tcp_connection_is_not_split():
    """Yarım saatte bir paket gönderen tek bağlantı, düzenli bağlantılar gibi görünmemeli."""
    keepalives = [_packet(i * 1800, dst=OUTSIDE) for i in range(20)]

    [flow] = build_flows(keepalives)

    assert flow.duration == 19 * 1800
    assert _findings(keepalives, "SEC-BEACON-001") == []


def test_udp_conversation_is_split_by_silence():
    limit = config.FLOW_UDP_IDLE_SECONDS
    reply = _udp(0.1, SERVER, CLIENT, 53, 50000, length=300)

    flows = build_flows([_udp(0), reply, _udp(limit + 0.1), _udp(limit * 2 + 1)])

    assert [(f.protocol, f.sent_packets, f.received_bytes) for f in flows] == [("UDP", 2, 300), ("UDP", 1, 0)]
    assert not flows[0].saw_start


def test_tcp_and_udp_on_the_same_ports_are_separate():
    assert {f.protocol for f in build_flows([_packet(0), _udp(1, dport=443)])} == {"TCP", "UDP"}


def test_capture_starting_mid_connection_is_marked():
    [flow] = build_flows([_packet(0), _packet(1, SERVER, CLIENT, 443, 50000)])

    assert (flow.src_ip, flow.saw_start, flow.established) == (CLIENT, False, False)


def test_capture_starting_at_syn_ack_keeps_the_direction():
    [flow] = build_flows([_packet(0, SERVER, CLIENT, 443, 50000, "SA"), _packet(0.1)])

    assert (flow.src_ip, flow.dst_port, flow.received_packets) == (CLIENT, 443, 1)
    assert (flow.saw_start, flow.established) == (False, False)


def test_ecn_syn_starts_a_flow():
    [flow] = build_flows([_packet(0, flags="SEC"), _packet(0.1, SERVER, CLIENT, 443, 50000, "SAE")])

    assert flow.saw_start and flow.established


def test_packet_order_in_the_file_does_not_matter():
    packets = _connections(range(0, 100, 5))
    shuffled = packets[:]
    random.Random(7).shuffle(shuffled)

    assert build_flows(shuffled) == build_flows(packets)
    assert shuffled != packets  # girdi yerinde sıralanmamalı: paket listesi bütün kurallarla ortaktır


def test_packets_that_belong_to_no_connection_are_left_out():
    good = _packet(1)
    bad = [
        replace(good, src_port=None, dst_port=None), replace(good, epoch_time=0.0),
        replace(good, src_ip=None), replace(good, dst_ip=None), replace(good, transport_protocol="ICMP"),
        replace(good, dst_port=None),
    ]

    [flow] = build_flows([*bad, good])

    assert flow.sent_packets == 1


def test_every_packet_and_byte_is_counted_once():
    rng = random.Random(11)
    packets = [
        _packet(
            i * 0.7, *rng.choice([(CLIENT, SERVER, 1, 2), (SERVER, CLIENT, 2, 1), (CLIENT, OUTSIDE, 1, 2)]),
            flags=rng.choice(["S", "SA", "A", "PA", "FA", "R", None]), length=rng.randrange(1500),
            transport_protocol=rng.choice(["TCP", "UDP"]),
        )
        for i in range(3000)
    ]

    flows = build_flows(packets)

    assert sum(f.sent_packets + f.received_packets for f in flows) == len(packets)
    assert sum(f.sent_bytes + f.received_bytes for f in flows) == sum(p.length for p in packets)
    assert [f.first_seen for f in flows] == sorted(f.first_seen for f in flows)


# --- SEC-LOGIN-BURST-001 ---

LOGIN_LIMIT = config.LOGIN_BURST_CONNECTION_THRESHOLD
LOGIN_WINDOW = config.LOGIN_BURST_TIME_WINDOW_SECONDS


def _logins(count, start=0.0, step=5.0, **kwargs):
    return _connections([start + i * step for i in range(count)], **({"src": OUTSIDE, "dport": 3389} | kwargs))


def test_login_burst_fires_exactly_at_the_threshold():
    assert _findings(_logins(LOGIN_LIMIT - 1), "SEC-LOGIN-BURST-001") == []

    [finding] = _findings(_logins(LOGIN_LIMIT), "SEC-LOGIN-BURST-001")

    assert (finding.source, finding.destination, finding.timestamp) == (OUTSIDE, SERVER, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "connection_count": LOGIN_LIMIT, "target_port": 3389, "time_window_seconds": LOGIN_WINDOW,
        "median_duration_seconds": 0.4, "median_sent_bytes": 300, "median_received_bytes": 700,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + (LOGIN_LIMIT - 1) * 5,
    }
    assert "RDP servisine (port 3389)" in finding.description


def test_login_window_end_is_exclusive():
    body = _logins(LOGIN_LIMIT - 1, step=1)

    def last(offset):
        return _connection(offset, 45000, OUTSIDE, SERVER, 3389)

    assert _findings(body + last(LOGIN_WINDOW), "SEC-LOGIN-BURST-001") == []
    assert len(_findings(body + last(LOGIN_WINDOW - 1), "SEC-LOGIN-BURST-001")) == 1


@pytest.mark.parametrize("port", config.LOGIN_BURST_PORTS)
def test_every_login_port_is_watched_and_named(port):
    [finding] = _findings(_logins(LOGIN_LIMIT, dport=port), "SEC-LOGIN-BURST-001")

    assert logins._SERVICE_NAMES[port] in finding.description


def test_ordinary_or_unanswered_connections_are_not_login_attempts():
    """Web trafiği oturum denemesi değildir; yanıtsızlar SEC-FAILED-TCP-001'in işidir."""
    assert _findings(_logins(LOGIN_LIMIT * 2, dport=443), "SEC-LOGIN-BURST-001") == []
    assert _findings(_logins(LOGIN_LIMIT * 2, answered=False), "SEC-LOGIN-BURST-001") == []


def test_login_attempts_are_counted_per_source_target_and_port():
    half = LOGIN_LIMIT // 2 + 1
    for other in ({"src": "198.51.100.7"}, {"dst": "192.168.1.21"}, {"dport": 22}):
        assert _findings(_logins(half) + _logins(half, 200, **other), "SEC-LOGIN-BURST-001") == []


def test_quiet_login_client_does_not_hide_the_next_attacker():
    packets = _logins(3, src=CLIENT) + _logins(LOGIN_LIMIT, 100)

    assert [f.source for f in _findings(packets, "SEC-LOGIN-BURST-001")] == [OUTSIDE]


# --- SEC-BEACON-001 ---

BEACON_LIMIT = config.BEACON_MIN_CONNECTIONS


def _beacon(count=BEACON_LIMIT, interval=60.0, **kwargs):
    return _connections([i * interval for i in range(count)], **({"dst": OUTSIDE} | kwargs))


def test_beacon_fires_exactly_at_the_threshold():
    assert _findings(_beacon(BEACON_LIMIT - 1), "SEC-BEACON-001") == []

    [finding] = _findings(_beacon(), "SEC-BEACON-001")

    assert (finding.source, finding.destination, finding.timestamp) == (CLIENT, OUTSIDE, T0)
    assert finding.severity is ThreatSeverity.LOW
    assert finding.evidence == {
        "connection_count": BEACON_LIMIT, "target_port": 443, "destination_names": [], "median_interval_seconds": 60.0,
        "regular_interval_ratio": 1.0, "median_duration_seconds": 0.4, "median_sent_bytes": 300,
        "median_received_bytes": 700, "first_seen_epoch": T0, "last_seen_epoch": T0 + (BEACON_LIMIT - 1) * 60,
    }
    assert "60 saniyede bir" in finding.description


@pytest.mark.parametrize(("interval", "reported"), [(9, False), (10, True), (3600, True)])
def test_beacon_needs_a_minimum_interval(interval, reported):
    """Saniyeler içinde art arda bağlanmak zamanlayıcı değil, yoğun kullanımdır."""
    assert bool(_findings(_beacon(interval=interval), "SEC-BEACON-001")) is reported


@pytest.mark.parametrize(("late", "reported"), [(3, True), (4, False)])
def test_beacon_tolerates_some_irregular_intervals(late, reported):
    """On aralıktan yedisi düzenliyse yeter: makine uyuyabilir, bağlantı gecikebilir."""
    gaps = [60.0] * (10 - late) + [600.0] * late
    offsets = [sum(gaps[:i]) for i in range(11)]

    assert bool(_findings(_connections(offsets, dst=OUTSIDE), "SEC-BEACON-001")) is reported


@pytest.mark.parametrize(("jitter", "reported"), [(6, True), (7, False)])
def test_beacon_interval_tolerance(jitter, reported):
    gaps = [60.0] * 5 + [60.0 - jitter, 60.0 + jitter] * 2 + [60.0]
    if not reported:
        gaps += [60.0 - jitter, 60.0 + jitter] * 2
    offsets = [sum(gaps[:i]) for i in range(len(gaps) + 1)]

    assert bool(_findings(_connections(offsets, dst=OUTSIDE), "SEC-BEACON-001")) is reported


def test_human_browsing_is_not_a_beacon():
    rng = random.Random(3)
    offsets = [0.0]
    for _ in range(60):
        offsets.append(offsets[-1] + rng.expovariate(1 / 60) + 1)

    assert _findings(_connections(offsets, dst=OUTSIDE), "SEC-BEACON-001") == []


def test_parallel_connections_count_as_one_moment():
    """Her seferinde iki bağlantı açan istemcinin düzeni de görünür; sayısı iki katına çıkmaz."""
    offsets = [i * 60 + extra for i in range(BEACON_LIMIT) for extra in (0, 0.5)]

    [finding] = _findings(_connections(offsets, dst=OUTSIDE), "SEC-BEACON-001")

    assert finding.evidence["median_interval_seconds"] == 60.0
    assert finding.evidence["connection_count"] == BEACON_LIMIT * 2
    assert _findings(_connections(offsets[:-2], dst=OUTSIDE), "SEC-BEACON-001") == []


@pytest.mark.parametrize("quiet", [{"dst": SERVER}, {"answered": False}, {"dst": "bozuk"}])
def test_internal_unanswered_or_unparsable_targets_are_not_beacons(quiet):
    assert _findings(_beacon(20, **quiet), "SEC-BEACON-001") == []


def test_other_services_do_not_mix_into_or_hide_a_beacon():
    few = _connections([-29, -17, -5], dst="9.9.9.9", dport=80)
    fast = _connections([i * 2 for i in range(30)], dst="1.1.1.1", dport=80)
    irregular = _connections([i * i * 7 for i in range(15)], dst="8.8.8.8", dport=80)

    findings = _findings(few + fast + irregular + _beacon(), "SEC-BEACON-001")

    assert [(f.destination, f.evidence["target_port"]) for f in findings] == [(OUTSIDE, 443)]


def _answer(name: str, ip: str = OUTSIDE) -> PacketInfo:
    return _udp(-1, "192.168.1.1", CLIENT, 53, 40000, application_protocol="DNS", dns_answers=((ip, name),))


@pytest.mark.parametrize(
    ("names", "severity"),
    [
        (["c.go-mpulse.net"], ThreatSeverity.INFO),
        (["C.GO-MPULSE.NET.", "c.go-mpulse.net.cdn.cloudflare.net"], ThreatSeverity.INFO),
        (["windowsupdate.com"], ThreatSeverity.INFO),
        ([], ThreatSeverity.LOW),
        (["finalcortex.com"], ThreatSeverity.LOW),
        (["c.go-mpulse.net", "finalcortex.com"], ThreatSeverity.LOW),
        (["fakewindowsupdate.com"], ThreatSeverity.LOW),
        (["windowsupdate.com.evil.net"], ThreatSeverity.LOW),
        (["evil.net.cdn.cloudflare.net"], ThreatSeverity.LOW),
    ],
)
def test_known_service_is_informational_only_when_every_name_is_known(names, severity):
    """Bulgu asla silinmez; benzer yazılan ya da aynı IP'yi paylaşan ad indirim almaz."""
    [finding] = _findings([_answer(name) for name in names] + _beacon(), "SEC-BEACON-001")

    assert finding.severity is severity
    assert finding.evidence["destination_names"] == sorted({n.lower().rstrip(".") for n in names})
    assert ("bilinen bir güncelleme" in finding.description) is (severity is ThreatSeverity.INFO)


def test_name_of_another_address_does_not_excuse_a_beacon():
    [finding] = _findings([_answer("windowsupdate.com", "8.8.8.8"), *_beacon()], "SEC-BEACON-001")

    assert finding.severity is ThreatSeverity.LOW


@pytest.mark.parametrize(
    ("src", "dst", "reported"),
    [
        ("147.32.84.165", "147.32.84.171", False),
        ("147.32.84.165", "147.32.85.171", True),
        ("2a00:1450::1", "2a00:1450::2", False),
        ("2a00:1450::1", "2a00:1450:0:1::2", True),
        ("192.168.1.5", "2a00:1450::2", True),
    ],
)
def test_target_in_the_same_network_is_not_a_beacon(src, dst, reported):
    """Kampüs ağı içeride de genel adres kullanır; dosya sunucusu dış hedef değildir."""
    assert bool(_findings(_beacon(src=src, dst=dst), "SEC-BEACON-001")) is reported
