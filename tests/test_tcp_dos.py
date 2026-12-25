# tests/test_tcp_dos.py
"""SEC-TCP-FLOOD-001 ve SEC-SLOWLORIS-001."""
import pytest

import config
from modules.app_layer.http import read_http
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.tcp_dos import detect_slowloris, detect_tcp_flood

T0 = 1_700_000_000.0
ATTACKER, SERVER, OTHER_SERVER = "93.184.216.34", "192.168.1.80", "192.168.1.81"
PACKETS = config.TCP_FLOOD_PACKET_THRESHOLD
WINDOW = config.TCP_FLOOD_TIME_WINDOW_SECONDS


def _tcp(offset, src, sport, dst, dport, flags="A", length=54, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": length, "src_port": sport, "dst_port": dport, "tcp_flags": flags,
    }
    return PacketInfo(**(fields | overrides))


def _flood(count=PACKETS, *, src=ATTACKER, dst=SERVER, flags="A", step=0.001, start=0.0, **overrides):
    """Her paketi yeni bir kaynak porttan gelen, yanıtsız flood."""
    return [
        _tcp(start + i * step, src, 1024 + i, dst, 80, flags, **overrides) for i in range(count)
    ]


def _single_flow(count=PACKETS, *, answer="R", flags="A", step=0.001):
    """Tek bağlantıdan flood; `answer` hedefin her pakete yanıtıdır (None: susar)."""
    packets = []
    for i in range(count):
        packets.append(_tcp(i * step, ATTACKER, 40000, SERVER, 80, flags))
        if answer:
            packets.append(_tcp(i * step + step / 2, SERVER, 80, ATTACKER, 40000, answer))
    return packets


def _host(i) -> str:
    return f"93.185.{i // 200}.{i % 200 + 1}"


def _reflection(count=PACKETS):
    return [_tcp(i * 0.001, _host(i), 80, SERVER, 10000 + i, "SA", 58) for i in range(count)]


def _floods(packets) -> list[ThreatFinding]:
    return detect_tcp_flood(DetectionContext(packets))


def test_ack_flood_is_reported_with_full_evidence():
    [finding] = _floods(_flood())

    assert (finding.rule_id, finding.severity) == ("SEC-TCP-FLOOD-001", ThreatSeverity.HIGH)
    assert (finding.source, finding.destination, finding.timestamp) == (ATTACKER, SERVER, T0)
    assert "ACK" in finding.title and "yansıtma" not in finding.description
    assert finding.evidence == {
        "packet_count": PACKETS,
        "connection_count": PACKETS,
        "distinct_source_count": 1,
        "tcp_packet_types": [f"ACK: {PACKETS}"],
        "total_bytes": PACKETS * 54,
        "time_window_seconds": WINDOW,
        "first_seen_epoch": T0,
        "last_seen_epoch": pytest.approx(T0 + (PACKETS - 1) * 0.001, abs=0.001),
        "sampled_sources": [ATTACKER],
        "target_port": 80,
    }


def test_syn_ack_reflection_names_the_reflected_port():
    [finding] = _floods(_reflection())
    assert "SYN-ACK" in finding.title and "yansıtma" in finding.description
    assert (finding.source, finding.evidence["reflector_port"]) == ("VARIOUS", 80)
    assert "target_port" not in finding.evidence
    assert finding.evidence["distinct_source_count"] == PACKETS


def test_syn_ack_reflection_from_a_single_server_is_not_a_port_scan():
    assert _floods([_tcp(i * 0.001, ATTACKER, 80, SERVER, 10000 + i, "SA") for i in range(PACKETS)])


@pytest.mark.parametrize("flags", ["R", "RA"])
def test_rst_flood_is_reported(flags):
    [finding] = _floods(_flood(flags=flags))
    assert "RST" in finding.title


def test_one_packet_below_threshold_is_silent():
    assert not _floods(_flood(PACKETS - 1))
    assert not _floods(_single_flow(PACKETS - 1))


def test_window_end_is_exclusive():
    early = _flood(PACKETS - 1)
    assert not _floods([*early, _tcp(WINDOW, ATTACKER, 60000, SERVER, 80)])
    assert _floods([*early, _tcp(WINDOW - 0.001, ATTACKER, 60000, SERVER, 80)])


def test_single_connection_flood_rejected_by_the_target_is_reported():
    [finding] = _floods(_single_flow())
    assert finding.evidence["connection_count"] == 1


def test_acks_of_a_one_way_download_are_silent():
    """Yalnız bir yönü gören kayıt: hedef susar ama paketler tek bir bağlantınındır."""
    assert not _floods(_single_flow(PACKETS * 4, answer=None))


def test_download_already_running_when_capture_starts_is_silent():
    assert not _floods(_single_flow(PACKETS * 4, answer="PA"))


def test_download_reset_at_the_end_is_silent():
    packets = _single_flow(PACKETS * 4, answer="A")
    assert not _floods([*packets, _tcp(60, SERVER, 80, ATTACKER, 40000, "R")])


def test_later_handshakes_on_the_same_ports_do_not_hide_the_flood():
    packets = _flood()
    for i in range(PACKETS):
        packets.append(_tcp(20 + i * 0.001, ATTACKER, 1024 + i, SERVER, 80, "S"))
        packets.append(_tcp(20 + i * 0.001 + 0.0001, SERVER, 80, ATTACKER, 1024 + i, "SA"))
    assert [f.destination for f in _floods(packets)] == [SERVER]


def test_handshake_after_a_stray_packet_explains_what_follows():
    """Kapanmış eski bağlantının artığı, aynı portlardan açılan yenisini şüpheli yapmaz."""
    strays = _flood(flags="RA", step=0.1)
    assert not _floods(strays + _flood(flags="S", start=60) + _flood(start=61))


def test_running_download_does_not_hide_a_flood_on_another_host():
    findings = _floods(_single_flow(PACKETS * 2, answer="PA") + _flood(dst=OTHER_SERVER))
    assert [f.destination for f in findings] == [OTHER_SERVER]


def test_connections_with_a_visible_syn_are_silent():
    syns = _flood(PACKETS, flags="S")
    assert not _floods(syns + _flood(PACKETS, start=1))


def test_syn_flood_is_left_to_its_own_rule():
    assert not _floods(_flood(PACKETS * 2, flags="S"))


def test_scanner_receiving_answers_to_its_own_syns_is_silent():
    syns = [_tcp(i * 0.001, SERVER, 50000, ATTACKER, 1 + i, "S") for i in range(PACKETS * 2)]
    resets = [_tcp(i * 0.001 + 0.0005, ATTACKER, 1 + i, SERVER, 50000, "RA") for i in range(PACKETS * 2)]
    assert not _floods(syns + resets)


def test_one_way_capture_of_a_busy_client_is_silent():
    """Yalnız gelen yön: istemcinin SYN'i görünmez ama sunucu el sıkışmadan sonra veri yollar."""
    packets = []
    for i in range(PACKETS * 2):
        packets.append(_tcp(i * 0.001, _host(i), 443, SERVER, 10000 + i, "SA"))
        packets.append(_tcp(i * 0.001 + 0.1, _host(i), 443, SERVER, 10000 + i, "PA", 900))
    assert not _floods(packets)


def test_ack_scan_is_not_a_flood():
    probes = [_tcp(i * 0.002, ATTACKER, 50000, SERVER, 1 + i) for i in range(PACKETS * 2)]
    resets = [_tcp(i * 0.002 + 0.001, SERVER, 1 + i, ATTACKER, 50000, "R") for i in range(PACKETS * 2)]
    assert not _floods(probes + resets)


def test_many_sources_on_many_ports_are_a_flood():
    assert _floods([_tcp(i * 0.001, _host(i), 5000, SERVER, 1 + i) for i in range(PACKETS)])


def test_one_target_does_not_hide_the_next():
    findings = _floods(_flood(5) + _flood(dst=OTHER_SERVER) + _flood(dst="192.168.1.82"))
    assert [f.destination for f in findings] == [OTHER_SERVER, "192.168.1.82"]


def test_one_way_download_does_not_hide_a_later_flood():
    assert [f.timestamp for f in _floods(_single_flow(answer=None) + _flood(start=60))] == [T0 + 60]


def test_unsorted_packets_are_reported():
    [finding] = _floods(_flood()[::-1])
    assert finding.timestamp == T0


def test_flood_packets_without_time_are_ignored():
    assert not _floods(_flood(epoch_time=0.0))


def test_ipv6_flood_is_reported():
    [finding] = _floods(_flood(src="2606:2800::1", dst="2001:db8::80"))
    assert finding.destination == "2001:db8::80"


# --- Slowloris ---

CONNECTIONS = config.SLOWLORIS_CONNECTION_THRESHOLD
HOLD = config.SLOWLORIS_MIN_DURATION_SECONDS


def _slow(count=CONNECTIONS, *, src=ATTACKER, dst=SERVER, port=80, hold=HOLD, start=0.0, step=0.0,
          reply=66, sent=70, first_port=20000, **overrides):
    """`count` bağlantı: el sıkışma, `hold` saniye sonra bir satır başlık ve sunucunun yanıtı."""
    packets = []
    for i in range(count):
        begin, sport = start + i * step, first_port + i
        there, back = (src, sport, dst, port), (dst, port, src, sport)
        packets += [
            _tcp(begin, *there, "S", 66, **overrides), _tcp(begin, *back, "SA", 66, **overrides),
            _tcp(begin + hold / 2, *back, "A", reply, **overrides),
            _tcp(begin + hold, *there, "PA", sent, **overrides),
        ]
    return packets


def _slows(packets) -> list[ThreatFinding]:
    return detect_slowloris(DetectionContext(packets))


def test_slowloris_is_reported_with_full_evidence():
    [finding] = _slows(_slow())

    assert (finding.rule_id, finding.severity) == ("SEC-SLOWLORIS-001", ThreatSeverity.MEDIUM)
    assert (finding.source, finding.destination, finding.timestamp) == (ATTACKER, SERVER, T0)
    assert finding.evidence == {
        "concurrent_connection_count": CONNECTIONS,
        "connection_count": CONNECTIONS,
        "target_port": 80,
        "median_duration_seconds": HOLD,
        "median_sent_bytes": 136,
        "median_received_bytes": 132,
        "first_seen_epoch": T0,
        "last_seen_epoch": T0 + HOLD,
    }


def test_one_connection_below_threshold_is_silent():
    assert not _slows(_slow(CONNECTIONS - 1))


def test_connections_must_be_open_at_the_same_time():
    """Biri kapanırken öbürü açılan bağlantılar üst üste binmez."""
    assert not _slows(_slow(CONNECTIONS - 1) + _slow(1, start=HOLD, first_port=60000))
    assert _slows(_slow(CONNECTIONS - 1) + _slow(1, start=HOLD - 0.1, first_port=60000))


def test_peak_and_its_time_are_reported():
    [finding] = _slows(_slow(5) + _slow(start=100, step=0.01, first_port=40000))
    assert finding.evidence["concurrent_connection_count"] == CONNECTIONS
    assert finding.evidence["connection_count"] == CONNECTIONS + 5
    assert finding.timestamp == pytest.approx(T0 + 100 + (CONNECTIONS - 1) * 0.01, abs=0.001)


def test_short_connections_are_silent():
    assert not _slows(_slow(CONNECTIONS * 4, hold=HOLD - 0.1))


def test_office_behind_nat_that_receives_pages_is_silent():
    limit = config.SLOWLORIS_MAX_REPLY_BYTES
    assert not _slows(_slow(CONNECTIONS * 4, reply=66 + limit + 1))
    assert _slows(_slow(reply=66 + limit))


def test_uploading_clients_are_silent():
    limit = config.SLOWLORIS_MAX_SENT_BYTES_PER_SECOND * HOLD
    assert not _slows(_slow(CONNECTIONS * 4, sent=66 + limit + 1))
    assert _slows(_slow(sent=66 + limit))


def test_acknowledgements_of_a_long_attack_are_not_data():
    packets = _slow(hold=3600)
    for i in range(CONNECTIONS):
        packets += [_tcp(1 + n * 12, SERVER, 80, ATTACKER, 20000 + i, "A", 66) for n in range(290)]
    assert _slows(packets)


def test_unanswered_connections_are_silent():
    assert not _slows([p for p in _slow(CONNECTIONS * 2) if p.src_ip == ATTACKER])


def test_other_services_are_silent():
    assert not _slows(_slow(port=5432))


def test_connections_of_different_sources_are_not_added_up():
    assert not _slows(_slow(CONNECTIONS - 1) + _slow(CONNECTIONS - 1, src="93.184.216.35"))


def test_one_server_does_not_hide_the_next():
    findings = _slows(_slow(3) + _slow(dst=OTHER_SERVER) + _slow(dst="192.168.1.82"))
    assert [f.destination for f in findings] == [OTHER_SERVER, "192.168.1.82"]


def test_slow_connections_without_time_are_ignored():
    assert not _slows(_slow(epoch_time=0.0))


def test_ipv6_slowloris_is_reported():
    [finding] = _slows(_slow(src="2606:2800::1", dst="2001:db8::80"))
    assert finding.source == "2606:2800::1"


def _pool(count=CONNECTIONS, *, answer=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", later=(), port=8080):
    """Yanıtını almış ve boşta bekleyen bağlantılar; `later` sonradan giden istemci paketleri (bayrak, boy)."""
    packets = []
    for i in range(count):
        there, back = (ATTACKER, 30000 + i, SERVER, port), (SERVER, port, ATTACKER, 30000 + i)
        packets += [
            _tcp(0, *there, "S", 66), _tcp(0, *back, "SA", 66),
            _tcp(1, *there, "PA", 120, app=read_http(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")),
            _tcp(2, *back, "PA", 110, app=read_http(answer)),
            *(_tcp(5 + n, *there, flags, length) for n, (flags, length) in enumerate(later)),
            _tcp(HOLD + 1, *there, "A", 67), _tcp(HOLD + 1, *back, "A", 66),
        ]
    return packets


def test_idle_keep_alive_pool_is_only_low():
    """Ters vekilin 60 boşta bağlantısı MEDIUM oluyordu (2. denetim T8)."""
    [finding] = _slows(_pool())

    assert finding.severity is ThreatSeverity.LOW
    assert "havuz" in finding.description


@pytest.mark.parametrize("later", [[("PA", 62)], [("A", 90)]])
def test_unfinished_second_request_is_not_an_idle_pool(later):
    """Saldırgan önce tam bir istek gönderip ardından başlıkları damlatabilir."""
    assert [f.severity for f in _slows(_pool(later=later))] == [ThreatSeverity.MEDIUM]


@pytest.mark.parametrize("answer", [
    b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\nx", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
])
def test_slow_read_is_not_an_idle_pool(answer):
    assert [f.severity for f in _slows(_pool(answer=answer))] == [ThreatSeverity.MEDIUM]


def test_empty_answers_complete_a_request():
    assert _slows(_pool(answer=b"HTTP/1.1 304 Not Modified\r\n\r\n"))[0].severity is ThreatSeverity.LOW


def test_idle_connections_do_not_dilute_an_attack():
    packets = _pool(CONNECTIONS * 3) + _slow(port=8080)
    assert [f.severity for f in _slows(packets)] == [ThreatSeverity.MEDIUM]
    # Eşik altındaki yarım bağlantılar ise havuzu saldırıya çevirmez.
    assert [f.severity for f in _slows(_pool() + _slow(CONNECTIONS - 1, port=8080))] == [ThreatSeverity.LOW]
