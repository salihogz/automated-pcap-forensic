# tests/test_kerberoast.py
"""Çevrimdışı kırılacak Kerberos bileti toplama kuralı: SEC-KERBEROAST-001."""
import random

import pytest

import config
from modules.app_layer.kerberos import KerberosMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, KDC = "192.168.1.10", "192.168.1.2"
SERVICES, USERS = config.KERBEROAST_SERVICE_THRESHOLD, config.ASREP_ROAST_USER_THRESHOLD
WINDOW = config.KERBEROAST_TIME_WINDOW_SECONDS


def _packet(kind, offset=0.0, *, user="ali", service="", ticket=None, reply=None, preauth=None, client=CLIENT,
            server=KDC, port=50000, **overrides) -> PacketInfo:
    ends = (client, server, port, 88) if kind.endswith("REQ") else (server, client, 88, port)
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": ends[0], "dst_ip": ends[1], "is_ipv6": ":" in client,
        "network_protocol": "IPv6" if ":" in client else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 1400, "src_port": ends[2], "dst_port": ends[3], "tcp_flags": "PA",
        "app": KerberosMessage(kind, None, user, service, "LAB", (), ticket, reply, preauth),
    }
    return PacketInfo(**(fields | overrides))


def _tickets(count=SERVICES, *, etype=23, name="MSSQLSvc/db{}.lab", start=0.0, step=1.0, **fields):
    return [
        _packet("TGS-REP", start + i * step, service=name.format(i), ticket=etype, reply=18, port=40000 + i, **fields)
        for i in range(count)
    ]


def _roast(count=USERS, *, etype=23, preauth=False, name="kisi{}", **fields):
    packets = []
    for i in range(count):
        user = name.format(i)
        packets.append(_packet("AS-REQ", i, user=user, preauth=preauth, port=41000 + i, **fields))
        packets.append(_packet("AS-REP", i + 0.25, user=user, service="krbtgt/LAB", ticket=18, reply=etype,
                               port=41000 + i, **fields))
    return packets


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-KERBEROAST-001"]


@pytest.mark.parametrize(("build", "threshold"), [(_tickets, SERVICES), (_roast, USERS)])
def test_thresholds_are_inclusive(build, threshold):
    assert _findings(build(threshold - 1)) == []
    assert len(_findings(build(threshold))) == 1


def test_window_end_is_exclusive():
    late = _tickets(1, name="HTTP/son{}", start=WINDOW)
    early = _tickets(1, name="HTTP/son{}", start=WINDOW - 0.5)

    assert _findings([*_tickets(SERVICES - 1), *late]) == []
    assert len(_findings([*_tickets(SERVICES - 1), *early])) == 1


def test_kerberoast_evidence():
    packets = [*_tickets(), *_tickets(1, start=SERVICES)]  # ilk servis ikinci kez istendi
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (CLIENT, KDC, T0)
    assert (finding.severity, finding.title) == (ThreatSeverity.MEDIUM, "Kerberoasting Şüphesi")
    assert finding.evidence == {
        "distinct_account_count": SERVICES, "weak_ticket_count": SERVICES + 1,
        "sampled_accounts": sorted(f"mssqlsvc/db{i}.lab" for i in range(SERVICES))[:10],
        "sampled_hosts": [KDC], "time_window_seconds": WINDOW,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + SERVICES,
    }


def test_aes_tickets_are_silent():
    assert _findings(_tickets(SERVICES * 5, etype=18)) == []


@pytest.mark.parametrize("name", ["cifs/dosya{}.lab", "HOST/pc{}.lab", "ldap/dc{}.lab", "krbtgt/ALAN{}", "PC{}$"])
def test_machine_accounts_are_silent(name: str):
    """Dosya sunucularını dolaşan yedekleme ve envanter yazılımı."""
    assert _findings(_tickets(SERVICES * 5, name=name)) == []


def test_one_legacy_service_used_all_day_is_silent():
    assert _findings(_tickets(SERVICES * 20, name="MSSQLSvc/eski.lab")) == []


def test_many_clients_of_legacy_services_are_silent():
    packets = [p for i in range(40) for p in _tickets(SERVICES - 1, client=f"192.168.1.{50 + i}")]

    assert _findings(packets) == []


def test_asrep_roast_is_named_separately():
    [finding] = _findings(_roast())

    assert finding.title == "AS-REP Roasting Şüphesi"
    assert finding.evidence["sampled_accounts"] == sorted(f"kisi{i}" for i in range(USERS))[:10]


@pytest.mark.parametrize("fields", [
    {"preauth": True},      # olağan oturum açma
    {"preauth": None},      # kesik istek: bilinmiyor
    {"etype": 18},          # ön kimlik istemeyen Unix alanı, AES
    {"name": "pc{}$"},      # bilgisayar hesapları
    {"name": "ayni"},       # ön kimliği bilerek kapatılmış tek hesap
])
def test_ordinary_logons_are_silent(fields):
    assert _findings(_roast(USERS * 5, **fields)) == []


def test_answer_belongs_to_the_last_request_on_the_connection():
    """İstemci önce kanıtsız sorar, 25 alır, sonra kanıtla yeniden ister; bu olağan akıştır."""
    packets = []
    for i in range(USERS * 3):
        common = {"user": f"kisi{i}", "port": 42000 + i}
        packets += [
            _packet("AS-REQ", i, preauth=False, **common), _packet("AS-REQ", i + 0.25, preauth=True, **common),
            _packet("AS-REP", i + 0.5, reply=23, **common),
        ]

    assert _findings(packets) == []


def test_requests_alone_and_reversed_ports_are_ignored():
    assert _findings([p for p in _roast(USERS * 3) if p.dst_port == 88]) == []
    assert _findings(_tickets(SERVICES * 3, src_port=50000, dst_port=88)) == []


def test_long_collection_is_one_finding():
    assert len(_findings(_tickets(300, step=5.0))) == 1


def test_packets_without_time_are_ignored():
    assert _findings([*_tickets(epoch_time=0.0), *_roast(epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings(_tickets(client="fd00::10", server="fd00::2"))

    assert finding.source == "fd00::10"
