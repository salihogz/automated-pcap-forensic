# tests/test_dns_rebinding.py
"""DNS yeniden bağlama kuralı: SEC-DNS-REBIND-001."""
import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.dns_rebinding import detect_dns_rebinding

T0 = 1_700_000_000.0
CLIENT, RESOLVER = "192.168.1.10", "192.168.1.1"
PUBLIC, INNER, NAME = "93.184.216.34", "192.168.1.254", "a.kotu.com"
WINDOW, SHARED = config.DNS_REBIND_TIME_WINDOW_SECONDS, config.DNS_REBIND_SHARED_DOMAIN_COUNT


def _reply(offset=0.0, *ips, name=NAME, client=CLIENT, server=RESOLVER, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": server, "dst_ip": client, "is_ipv6": ":" in client,
        "network_protocol": "IPv6" if ":" in client else "IPv4", "transport_protocol": "UDP",
        "application_protocol": "DNS", "length": 90, "src_port": 53, "dst_port": 40000, "tcp_flags": None,
        "dns_query_name": name, "dns_query_type": "A", "dns_is_response": True, "dns_rcode": 0,
        "dns_transaction_id": 7, "dns_answers": tuple((ip, name) for ip in ips),
    }
    return PacketInfo(**(fields | overrides))


def _findings(*packets) -> list[ThreatFinding]:
    return detect_dns_rebinding(DetectionContext(list(packets)))


def test_evidence_is_complete_and_order_independent():
    [finding] = _findings(_reply(5, INNER, name="A.kotu.com."), _reply(0, PUBLIC))

    assert (finding.source, finding.destination, finding.timestamp) == (CLIENT, INNER, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "rebind_count": 1, "dns_server": RESOLVER, "public_ip": PUBLIC, "sampled_inner_ips": [INNER],
        "sampled_queries": [NAME], "time_window_seconds": WINDOW,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + 5,
    }


def test_window_end_is_exclusive():
    assert _findings(_reply(0, PUBLIC), _reply(WINDOW, INNER)) == []
    assert len(_findings(_reply(0, PUBLIC), _reply(WINDOW - 0.5, INNER))) == 1


def test_both_addresses_in_one_reply():
    assert len(_findings(_reply(0, INNER, PUBLIC))) == 1


def test_captive_portal_order_is_silent():
    """Giriş sayfası önce kendi özel adresini verir, girişten sonra ad gerçeğe döner."""
    assert _findings(_reply(0, INNER), _reply(5, PUBLIC)) == []


def test_only_private_answers_are_silent():
    assert _findings(*(_reply(i, INNER) for i in range(20))) == []


def test_split_dns_on_two_servers_is_silent():
    assert _findings(_reply(0, PUBLIC, server="9.9.9.9"), _reply(5, INNER)) == []


def test_two_clients_are_not_mixed():
    assert _findings(_reply(0, PUBLIC), _reply(5, INNER, client="192.168.1.11")) == []


def test_local_names_are_silent():
    assert _findings(_reply(0, PUBLIC, name="nas.local"), _reply(5, INNER, name="nas.local")) == []


@pytest.mark.parametrize(("inner", "severity"), [
    ("10.0.0.1", ThreatSeverity.MEDIUM), ("169.254.169.254", ThreatSeverity.MEDIUM),
    ("fd00::1", ThreatSeverity.MEDIUM), ("::ffff:192.168.1.1", ThreatSeverity.MEDIUM),
    ("127.0.0.1", ThreatSeverity.LOW), ("0.0.0.0", ThreatSeverity.LOW), ("::1", ThreatSeverity.LOW),
])
def test_inner_address_kinds(inner, severity):
    [finding] = _findings(_reply(0, PUBLIC), _reply(5, inner))

    assert finding.severity is severity


@pytest.mark.parametrize("other", ["100.64.0.5", "224.0.0.1", "93.184.216.35", "bozuk"])
def test_other_addresses_are_silent(other):
    assert _findings(_reply(0, PUBLIC), _reply(5, other)) == []


def _blocked(count: int) -> list[PacketInfo]:
    return [
        _reply(offset + i, ip, name=f"site{i}.com") for i in range(count) for offset, ip in ((0, PUBLIC), (50, INNER))
    ]


def test_block_page_is_one_low_finding():
    [finding] = _findings(*_blocked(SHARED))

    assert finding.severity is ThreatSeverity.LOW
    assert (finding.destination, finding.evidence["rebind_count"]) == (INNER, SHARED)


def test_below_shared_count_stays_medium():
    findings = _findings(*_blocked(SHARED - 1))

    assert [f.severity for f in findings] == [ThreatSeverity.MEDIUM] * (SHARED - 1)


def test_scanning_the_network_is_one_finding():
    packets = [_reply(0, PUBLIC), *(_reply(1 + i * 0.1, f"192.168.1.{i + 1}") for i in range(100))]

    [finding] = _findings(*packets)

    assert finding.evidence["rebind_count"] == 100
    assert len(finding.evidence["sampled_inner_ips"]) == 10


def test_packets_without_time_are_ignored():
    assert _findings(_reply(0, PUBLIC, epoch_time=0.0), _reply(5, INNER)) == []
    assert _findings(_reply(0, PUBLIC), _reply(5, INNER, epoch_time=0.0)) == []


def test_ipv6_client():
    client, server = "2001:db8::5", "2001:db8::1"
    [finding] = _findings(
        _reply(0, "2606:4700::1111", client=client, server=server), _reply(5, "fd00::1", client=client, server=server)
    )

    assert finding.source == client


def test_windows_connectivity_probe_is_silent():
    """`dns.msftncsi.com`: A kaydı genel, AAAA kaydı sabit bir iç adres."""
    name = "dns.msftncsi.com"
    assert _findings(_reply(0, "131.107.255.255", name=name), _reply(1, "fd3e:4f5a:5b81::1", name=name)) == []
    assert len(_findings(_reply(0, "131.107.255.255", name=name), _reply(1, "fd3e:4f5a:5b81::2", name=name))) == 1


def test_link_local_answer_is_silent():
    assert _findings(_reply(0, "104.17.216.37"), _reply(1, "fe80::225:90ff:fe47:8160")) == []
