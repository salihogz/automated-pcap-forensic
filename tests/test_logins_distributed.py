# tests/test_logins_distributed.py
"""Dağıtık oturum denemesi (SEC-LOGIN-SPRAY-001) ve kısa SSH parola listesi (SEC-LOGIN-BURST-001)."""
import random
from dataclasses import replace

import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
SERVER = "10.70.0.21"
THRESHOLD, WINDOW = config.LOGIN_SPRAY_SOURCE_THRESHOLD, config.LOGIN_BURST_TIME_WINDOW_SECONDS
MAX_DURATION = config.LOGIN_ATTEMPT_MAX_DURATION_SECONDS
SSH_LIMIT, SSH_WINDOW = config.SSH_BURST_CONNECTION_THRESHOLD, config.SSH_BURST_TIME_WINDOW_SECONDS
SSH_MIN, SSH_MAX = config.SSH_ATTEMPT_MIN_SENT_BYTES, config.SSH_ATTEMPT_MAX_SENT_BYTES
ATTACKER = "185.220.40.9"


def _source(i: int) -> str:
    return f"185.220.41.{i + 1}"


def _packet(offset, src, dst, sport, dport, flags="A", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 60, "src_port": sport, "dst_port": dport, "tcp_flags": flags,
    }
    return PacketInfo(**(fields | overrides))


def _login(offset, src=ATTACKER, *, dst=SERVER, dport=21, sport=40000, sent=500, duration=2.0, closed=True,
           answered=True) -> list[PacketInfo]:
    """Kurulan, `sent` bayt gönderip 400 bayt alan ve `duration` saniyede kapanan bağlantı."""
    there, back = (src, dst, sport, dport), (dst, src, dport, sport)
    if not answered:
        return [_packet(offset, *there, "S")]
    return [
        _packet(offset, *there, "S", length=0),
        _packet(offset + 0.01, *back, "SA", length=400),
        _packet(offset + duration, *there, "FA" if closed else "PA", length=sent),
    ]


def _spray(sources=THRESHOLD, *, start=0.0, step=1.0, source=_source, first_port=40000, **kwargs) -> list[PacketInfo]:
    return [p for i in range(sources) for p in _login(start + i * step, source(i), sport=first_port + i, **kwargs)]


def _ssh(count=SSH_LIMIT, *, start=0.0, step=1.0, **kwargs) -> list[PacketInfo]:
    options = {"dport": 22, "sent": 2700} | kwargs
    return [p for i in range(count) for p in _login(start + i * step, sport=40000 + i, **options)]


def _findings(packets, rule_id="SEC-LOGIN-SPRAY-001") -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule_id]


def _bursts(packets) -> list[ThreatFinding]:
    return _findings(packets, "SEC-LOGIN-BURST-001")


# --- SEC-LOGIN-SPRAY-001 ---


def test_threshold_is_inclusive():
    assert _findings(_spray(THRESHOLD - 1)) == []
    assert len(_findings(_spray(THRESHOLD))) == 1


def test_window_end_is_exclusive():
    packets = _spray(THRESHOLD - 1)

    assert _findings(packets + _login(WINDOW)) == []
    assert len(_findings(packets + _login(WINDOW - 0.5))) == 1


def test_evidence_is_complete():
    """Kaynaklar sırayla ikişer kez dener; paket sırası karışık."""
    packets = _spray() + _spray(start=THRESHOLD, first_port=41000)
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == ("VARIOUS", SERVER, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "distinct_source_count": THRESHOLD, "connection_count": THRESHOLD * 2, "target_port": 21,
        "time_window_seconds": WINDOW, "median_duration_seconds": 2.0, "median_sent_bytes": 500,
        "median_received_bytes": 400, "first_seen_epoch": T0, "last_seen_epoch": T0 + THRESHOLD * 2 - 1,
        "sampled_sources": sorted(_source(i) for i in range(THRESHOLD))[:10],
    }
    assert "FTP servisine (port 21)" in finding.description
    assert f"{THRESHOLD} farklı kaynaktan" in finding.description
    assert "çok istemcili bir sunucuda" in finding.description


@pytest.mark.parametrize("port", config.LOGIN_BURST_PORTS)
def test_every_login_port_is_watched(port):
    assert len(_findings(_spray(dport=port))) == 1


def test_duration_limit_separates_real_sessions():
    assert len(_findings(_spray(duration=MAX_DURATION))) == 1
    assert _findings(_spray(THRESHOLD * 2, duration=MAX_DURATION + 1)) == []


@pytest.mark.parametrize(("port", "limit"), [
    (3389, config.LOGIN_SPRAY_MAX_SENT_BYTES), (22, config.LOGIN_SPRAY_SSH_MAX_SENT_BYTES),
])
def test_size_limit_separates_real_sessions(port, limit):
    assert len(_findings(_spray(dport=port, sent=limit))) == 1
    assert _findings(_spray(THRESHOLD * 2, dport=port, sent=limit + 1)) == []


def test_sessions_still_open_are_not_called_short():
    assert _findings(_spray(THRESHOLD * 2, closed=False)) == []


def test_unanswered_and_unrelated_connections_are_silent():
    assert _findings(_spray(THRESHOLD * 2, answered=False)) == []
    assert _findings(_spray(THRESHOLD * 2, dport=443)) == []


def test_many_connections_from_few_sources_are_silent():
    assert _findings(_spray(THRESHOLD * 2, source=lambda i: _source(i % 3))) == []


def test_targets_and_ports_are_counted_separately():
    half = THRESHOLD // 2 + 1
    for other in ({"dst": "10.70.0.22"}, {"dport": 23}):
        assert _findings(_spray(half) + _spray(half, source=lambda i: _source(i + 50), **other)) == []


def test_burst_source_is_not_reported_twice():
    """Tek başına yoğun deneyen kaynak eski kuralındır; dağıtık denemenin sayısına katılmaz."""
    burst = [p for i in range(config.LOGIN_BURST_CONNECTION_THRESHOLD) for p in _login(i, sport=50000 + i)]

    assert [f.source for f in _bursts(burst)] == [ATTACKER]
    assert _findings(_spray(THRESHOLD - 1) + burst) == []
    assert len(_findings(_spray(THRESHOLD) + burst)) == 1


def test_quiet_server_does_not_hide_the_next_target():
    packets = _spray(3, dst="10.70.0.5") + _spray(start=50)

    assert [f.destination for f in _findings(packets)] == [SERVER]


def test_separate_waves_are_separate_findings():
    assert len(_findings(_spray() + _spray(start=WINDOW * 2))) == 2


def test_spray_over_ipv6():
    [finding] = _findings(_spray(dst="2a00:1450:4001:81b::1", source=lambda i: f"2606:4700::{i + 1:x}"))

    assert finding.destination == "2a00:1450:4001:81b::1"


def test_packets_without_a_time_are_not_counted():
    timeless = [replace(p, epoch_time=0.0) for p in _spray() + _ssh()]

    assert _findings(timeless) == _bursts(timeless) == []
    assert len(_findings(timeless + _spray())) == 1


# --- SEC-LOGIN-BURST-001: kısa SSH parola listesi ---


def test_ssh_threshold_is_inclusive():
    assert _bursts(_ssh(SSH_LIMIT - 1)) == []

    [finding] = _bursts(_ssh(SSH_LIMIT))

    assert finding.evidence == {
        "connection_count": SSH_LIMIT, "target_port": 22, "time_window_seconds": SSH_WINDOW,
        "median_duration_seconds": 2.0, "median_sent_bytes": 2700, "median_received_bytes": 400,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + SSH_LIMIT - 1,
    }
    assert f"{SSH_WINDOW} saniye içinde {SSH_LIMIT} bağlantı" in finding.description


def test_ssh_window_end_is_exclusive():
    packets = _ssh(SSH_LIMIT - 1)

    assert _bursts(packets + _login(SSH_WINDOW, dport=22, sent=2700, sport=50000)) == []
    assert len(_bursts(packets + _login(SSH_WINDOW - 0.5, dport=22, sent=2700, sport=50000))) == 1


@pytest.mark.parametrize(("sent", "expected"), [(SSH_MIN - 1, 0), (SSH_MIN, 1), (SSH_MAX, 1), (SSH_MAX + 1, 0)])
def test_ssh_size_band(sent, expected):
    """Alt sınır port yoklayan izleme aracını, üst sınır komut çalıştıran betiği dışarıda bırakır."""
    assert len(_bursts(_ssh(SSH_LIMIT * 2, sent=sent))) == expected


def test_long_or_open_ssh_sessions_are_silent():
    assert len(_bursts(_ssh(duration=MAX_DURATION))) == 1
    assert _bursts(_ssh(SSH_LIMIT * 2, duration=MAX_DURATION + 1)) == []
    assert _bursts(_ssh(SSH_LIMIT * 2, closed=False)) == []


@pytest.mark.parametrize("port", [port for port in config.LOGIN_BURST_PORTS if port not in (22, 2222, 22222)])
def test_low_threshold_is_only_for_ssh(port):
    assert _bursts(_ssh(SSH_LIMIT * 2, dport=port)) == []


def test_long_ssh_list_is_reported_once():
    """Genel eşiği aşan denemenin pencere dışına taşan kuyruğu ikinci bulgu olmaz."""
    packets = _ssh(config.LOGIN_BURST_CONNECTION_THRESHOLD) + _login(WINDOW, dport=22, sport=50000)
    packets += [p for i in range(SSH_LIMIT) for p in _login(WINDOW + i, dport=22, sent=2700, sport=51000 + i)]

    [finding] = _bursts(packets)

    assert finding.evidence["time_window_seconds"] == WINDOW


def test_ordinary_ssh_client_does_not_hide_the_next_attacker():
    packets = _ssh(SSH_LIMIT * 2, sent=5000, src="10.70.0.7") + _ssh(start=100)

    assert [f.source for f in _bursts(packets)] == [ATTACKER]
