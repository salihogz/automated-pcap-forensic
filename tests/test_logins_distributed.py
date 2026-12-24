# tests/test_logins_distributed.py
"""Kısa SSH parola listesi (SEC-LOGIN-BURST-001)."""
import pytest

import config
from modules.models import PacketInfo, ThreatFinding
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
SERVER = "10.70.0.21"
WINDOW = config.LOGIN_BURST_TIME_WINDOW_SECONDS
MAX_DURATION = config.LOGIN_ATTEMPT_MAX_DURATION_SECONDS
SSH_LIMIT, SSH_WINDOW = config.SSH_BURST_CONNECTION_THRESHOLD, config.SSH_BURST_TIME_WINDOW_SECONDS
SSH_MIN, SSH_MAX = config.SSH_ATTEMPT_MIN_SENT_BYTES, config.SSH_ATTEMPT_MAX_SENT_BYTES
ATTACKER = "185.220.40.9"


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


def _ssh(count=SSH_LIMIT, *, start=0.0, step=1.0, **kwargs) -> list[PacketInfo]:
    options = {"dport": 22, "sent": 2700} | kwargs
    return [p for i in range(count) for p in _login(start + i * step, sport=40000 + i, **options)]


def _findings(packets, rule_id) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule_id]


def _bursts(packets) -> list[ThreatFinding]:
    return _findings(packets, "SEC-LOGIN-BURST-001")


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


@pytest.mark.parametrize("port", [port for port in config.LOGIN_BURST_PORTS if port != 22])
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
