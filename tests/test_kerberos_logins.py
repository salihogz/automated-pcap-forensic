# tests/test_kerberos_logins.py
"""Kerberos parola denemesi kuralı: SEC-KERBEROS-BRUTE-001."""
import random

import pytest

import config
from modules.app_layer.kerberos import KerberosMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, KDC = "192.168.1.10", "192.168.1.2"
USERS, ATTEMPTS = config.KERBEROS_SPRAY_USER_THRESHOLD, config.KERBEROS_BRUTE_ATTEMPT_THRESHOLD
WINDOW = config.KERBEROS_LOGIN_TIME_WINDOW_SECONDS


def _packet(kind, offset, *, user="", code=None, client=CLIENT, server=KDC, port=50000, **overrides) -> PacketInfo:
    ends = (client, server, port, 88) if kind == "AS-REQ" else (server, client, 88, port)
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": ends[0], "dst_ip": ends[1], "is_ipv6": ":" in client,
        "network_protocol": "IPv6" if ":" in client else "IPv4", "transport_protocol": "UDP",
        "application_protocol": None, "length": 250, "src_port": ends[2], "dst_port": ends[3], "tcp_flags": None,
        "app": KerberosMessage(kind, code, user, "krbtgt/LAB", "LAB", (), None, None, None),
    }
    return PacketInfo(**(fields | overrides))


def _try(user, offset=0.0, code=24, *, named=False, **fields) -> list[PacketInfo]:
    """İstek ve hata yanıtı; Windows gibi, yanıtta kullanıcı adı yoktur."""
    return [
        _packet("AS-REQ", offset, user=user, **fields),
        _packet("KRB-ERROR", offset + 0.25, user=user if named else "", code=code, **fields),
    ]


def _spray(count=USERS, *, start=0.0, step=1.0, code=24, **fields) -> list[PacketInfo]:
    return [p for i in range(count) for p in _try(f"kisi{i:03}", start + i * step, code, port=40000 + i, **fields)]


def _brute(count=ATTEMPTS, *, user="ali", start=0.0, step=1.0, code=24, **fields) -> list[PacketInfo]:
    return [p for i in range(count) for p in _try(user, start + i * step, code, port=45000 + i, **fields)]


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-KERBEROS-BRUTE-001"]


@pytest.mark.parametrize(("build", "threshold"), [(_spray, USERS), (_brute, ATTEMPTS)])
def test_thresholds_are_inclusive(build, threshold):
    assert _findings(build(threshold - 1)) == []
    assert len(_findings(build(threshold))) == 1


def test_window_end_is_exclusive():
    assert _findings([*_spray(USERS - 1), *_try("son", WINDOW)]) == []
    assert len(_findings([*_spray(USERS - 1), *_try("son", WINDOW - 0.5)])) == 1


def test_spray_evidence():
    packets = [*_spray(USERS - 1), *_try("Yok", 20, 6), _packet("AS-REP", 30, user="KISI003")]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (CLIENT, KDC, T0 + 0.25)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "distinct_user_count": USERS, "failed_attempt_count": USERS, "unknown_user_count": 1,
        "sampled_users": sorted([*(f"kisi{i:03}" for i in range(USERS - 1)), "yok"])[:10],
        "later_success_users": ["kisi003"], "sampled_hosts": [KDC], "time_window_seconds": WINDOW,
        "first_seen_epoch": T0 + 0.25, "last_seen_epoch": T0 + 20.25,
    }


def test_user_enumeration_by_unknown_names():
    [finding] = _findings(_spray(code=6))

    assert finding.evidence["unknown_user_count"] == USERS


@pytest.mark.parametrize("code", [25, 23, 37, 14])
def test_normal_flow_and_other_errors_are_not_counted(code: int):
    """25 her oturum açmada gelir; 23 süresi dolmuş parola, 37 saat farkı, 14 desteklenmeyen şifreleme."""
    assert _findings([*_spray(USERS * 5, code=code), *_brute(ATTEMPTS * 5, code=code)]) == []


def test_lockout_continues_the_same_attack():
    half = ATTEMPTS // 2

    assert len(_findings([*_brute(half), *_brute(ATTEMPTS - half, start=60, code=18)])) == 1


def test_disabled_account_alone_is_silent():
    assert _findings(_brute(ATTEMPTS * 3, code=18)) == []


def test_old_success_is_not_reported_as_result():
    [finding] = _findings([_packet("AS-REP", 0, user="ali"), *_brute(start=10)])

    assert finding.evidence["later_success_users"] == []


def test_name_in_the_error_is_enough_without_the_request():
    packets = [p for p in _spray(named=True) if p.src_port == 88]

    assert len(_findings(packets)) == 1


def test_error_without_any_name_is_ignored():
    assert _findings([p for p in _brute(ATTEMPTS * 3) if p.src_port == 88]) == []


def test_server_is_never_the_source():
    """Kalabalık ağda her hata sunucudan çıkar; sunucu saldırgan görünmemeli."""
    packets = [p for i in range(USERS * 3) for p in _try(f"kisi{i}", i, client=f"192.168.1.{20 + i}")]

    assert _findings(packets) == []


def test_long_attack_is_one_finding():
    assert len(_findings(_brute(500, step=10.0))) == 1


def test_spray_and_later_brute_are_separate():
    findings = _findings([*_spray(), *_brute(start=WINDOW * 3)])

    assert [f.title for f in findings] == ["Kerberos Parola Püskürtme Şüphesi", "Kerberos Parola Denemesi Şüphesi"]


def test_packets_without_time_are_ignored():
    assert _findings(_spray(epoch_time=0.0)) == []


def test_ipv6():
    [finding] = _findings(_spray(client="fd00::10", server="fd00::2"))

    assert finding.source == "fd00::10"
