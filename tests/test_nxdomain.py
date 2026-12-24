# tests/test_nxdomain.py
"""Var olmayan alan adı kuralı: SEC-NXDOMAIN-001."""
import random

import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.nxdomain import detect_nxdomain_burst

T0 = 1_700_000_000.0
CLIENT, RESOLVER = "192.168.1.10", "192.168.1.1"
THRESHOLD, WINDOW = config.NXDOMAIN_DOMAIN_THRESHOLD, config.NXDOMAIN_TIME_WINDOW_SECONDS


def _reply(offset=0.0, name="yok0.com", rcode=3, client=CLIENT, server=RESOLVER, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": server, "dst_ip": client, "is_ipv6": ":" in client,
        "network_protocol": "IPv6" if ":" in client else "IPv4", "transport_protocol": "UDP",
        "application_protocol": "DNS", "length": 90, "src_port": 53, "dst_port": 40000, "tcp_flags": None,
        "dns_query_name": name, "dns_query_type": "A", "dns_is_response": True, "dns_rcode": rcode,
        "dns_transaction_id": 7,
    }
    return PacketInfo(**(fields | overrides))


def _burst(count=THRESHOLD, *, start=0.0, step=0.5, name="yok{}.com", **overrides) -> list[PacketInfo]:
    return [_reply(start + i * step, name.format(i), **overrides) for i in range(count)]


def _findings(packets) -> list[ThreatFinding]:
    return detect_nxdomain_burst(DetectionContext(packets))


def test_threshold_is_inclusive():
    assert _findings(_burst(THRESHOLD - 1)) == []
    assert len(_findings(_burst())) == 1


def test_window_end_is_exclusive():
    packets = _burst(THRESHOLD - 1)

    assert _findings([*packets, _reply(WINDOW, "son.com")]) == []
    assert len(_findings([*packets, _reply(WINDOW - 0.5, "son.com")])) == 1


def test_evidence_is_complete():
    packets = [*_burst(), _reply(THRESHOLD, "WWW.yok0.com"), _reply(1, "var.com", rcode=0)]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (CLIENT, None, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "missing_domain_count": THRESHOLD, "nxdomain_reply_count": THRESHOLD + 1, "resolved_domain_count": 1,
        "time_window_seconds": WINDOW, "first_seen_epoch": T0, "last_seen_epoch": T0 + THRESHOLD,
        "sampled_queries": sorted(f"yok{i}.com" for i in range(THRESHOLD))[:10],
    }


@pytest.mark.parametrize("name", [
    "makine{}.sirket.com",  # arama soneki
    "rastgele{}",  # tarayıcının tek etiketli yoklaması
    "yazici{}.local",
    "{}.1.168.192.in-addr.arpa",
])
def test_ordinary_missing_names_are_silent(name):
    assert _findings(_burst(THRESHOLD * 2, name=name)) == []


@pytest.mark.parametrize("rcode", [0, 2, 5, None])
def test_only_name_not_found_counts(rcode):
    assert _findings(_burst(THRESHOLD * 2, rcode=rcode)) == []


def test_queries_are_not_evidence():
    """Sorgunun yanıt kodu yoktur; değer dolu gelse bile sunucu suçlanmaz."""
    assert _findings(_burst(THRESHOLD * 2, dns_is_response=False)) == []


def test_mostly_resolving_client_is_low():
    resolved = _burst(THRESHOLD + 1, name="var{}.com", rcode=0, step=0.1)

    [finding] = _findings([*_burst(), *resolved])

    assert finding.severity is ThreatSeverity.LOW


def test_equal_share_is_still_medium():
    [finding] = _findings([*_burst(), *_burst(name="var{}.com", rcode=0)])

    assert finding.severity is ThreatSeverity.MEDIUM


def test_forwarding_resolver_is_low():
    [finding] = _findings([*_burst(client=RESOLVER, server="9.9.9.9"), _reply(1, "a.com", rcode=0)])

    assert finding.source == RESOLVER
    assert finding.severity is ThreatSeverity.LOW
    assert "DNS sunucusudur" in finding.description


def test_clients_are_not_mixed():
    half = THRESHOLD // 2
    assert _findings([*_burst(half), *_burst(THRESHOLD - half, name="baska{}.com", client="192.168.1.11")]) == []


def test_two_waves_are_two_findings():
    first, second = _findings([*_burst(), *_burst(start=WINDOW * 3)])

    assert (first.timestamp, second.timestamp) == (T0, T0 + WINDOW * 3)


def test_packets_without_time_are_ignored():
    assert _findings([*_burst(THRESHOLD - 1), _reply(name="son.com", epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings(_burst(client="2001:db8::5", server="2001:db8::1"))

    assert finding.source == "2001:db8::5"
