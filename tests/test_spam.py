# tests/test_spam.py
"""Spam gönderen makine kuralı: SEC-SPAM-001."""
import random

import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
BOT = "192.168.1.10"
THRESHOLD, WINDOW = config.SPAM_SERVER_THRESHOLD, config.SPAM_TIME_WINDOW_SECONDS


def _server(i: int) -> str:
    return f"93.184.{i // 200}.{i % 200 + 1}"


def _packet(offset=0.0, src=BOT, dst="93.184.0.1", sport=40000, dport=25, flags="S", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 60, "src_port": sport, "dst_port": dport, "tcp_flags": flags,
    }
    return PacketInfo(**(fields | overrides))


def _spam(count=THRESHOLD, *, start=0.0, step=1.0, src=BOT, server=_server, **overrides) -> list[PacketInfo]:
    return [_packet(start + i * step, src, server(i), 40000 + i, **overrides) for i in range(count)]


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-SPAM-001"]


def test_threshold_is_inclusive():
    assert _findings(_spam(THRESHOLD - 1)) == []
    assert len(_findings(_spam(THRESHOLD))) == 1


def test_window_end_is_exclusive():
    packets = _spam(THRESHOLD - 1)

    assert _findings([*packets, _packet(WINDOW, dst=_server(500))]) == []
    assert len(_findings([*packets, _packet(WINDOW - 0.5, dst=_server(500))])) == 1


def test_evidence_is_complete():
    """İki bağlantı kurulmuş, bir sunucu ikinci kez denenmiş; paket sırası karışık."""
    packets = _spam()
    packets += [_packet(i + 0.1, _server(i), BOT, 25, 40000 + i, flags="SA") for i in (0, 1)]
    packets.append(_packet(THRESHOLD, dst=_server(0), sport=50000))
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (BOT, None, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "distinct_host_count": THRESHOLD, "connection_count": THRESHOLD + 1, "established_count": 2,
        "target_port": 25, "time_window_seconds": WINDOW,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + THRESHOLD,
        "sampled_hosts": sorted(_server(i) for i in range(THRESHOLD))[:10],
    }
    assert f"{THRESHOLD} farklı" in finding.description
    assert "meşru bir posta sunucusu" in finding.description


@pytest.mark.parametrize("port", [465, 587, 443])
def test_client_ports_are_not_counted(port):
    assert _findings(_spam(THRESHOLD * 2, dport=port)) == []


def test_repeated_attempts_to_one_server_are_silent():
    """İletiyi sıradaki tek sunucuya yeniden deneyen makine spam göndermiyordur."""
    assert _findings(_spam(THRESHOLD * 3, server=lambda _: _server(0))) == []


def test_internal_mail_servers_are_silent():
    assert _findings(_spam(THRESHOLD * 2, server=lambda i: f"10.0.0.{i + 1}")) == []


def test_public_addresses_of_own_network_are_not_external():
    """Üniversite ağında içerideki sunucular da genel adres kullanır."""
    def server(i):
        return f"147.32.84.{i + 1}"

    assert _findings(_spam(src="147.32.84.200", server=server)) == []
    assert len(_findings(_spam(src="147.32.85.200", server=server))) == 1


def test_mail_server_receiving_from_many_hosts_is_silent():
    """Kayıt bağlantıların ortasında başlasa da yanıt veren sunucu gönderen sayılmaz."""
    replies = [_packet(i, "147.32.84.5", _server(i), 25, 25, flags="PA") for i in range(THRESHOLD * 2)]
    incoming = [_packet(i, _server(i), "147.32.84.5", 40000 + i) for i in range(THRESHOLD * 2)]

    assert _findings(replies) == []
    assert _findings(incoming) == []


def test_udp_is_not_mail():
    assert _findings(_spam(transport_protocol="UDP", tcp_flags=None)) == []


def test_quiet_or_internal_sender_does_not_hide_the_next():
    packets = [
        *_spam(3, src="192.168.1.2", start=-20),
        *_spam(src="147.32.84.200", start=-10, server=lambda i: f"147.32.84.{i + 1}"),
        *_spam(), *_spam(src="192.168.1.11", start=1),
    ]

    assert [f.source for f in _findings(packets)] == [BOT, "192.168.1.11"]


def test_two_waves_are_two_findings_with_their_own_counts():
    first, second = _findings([*_spam(), *_spam(THRESHOLD + 5, start=WINDOW * 3)])

    assert first.evidence["distinct_host_count"] == THRESHOLD
    assert second.evidence["distinct_host_count"] == THRESHOLD + 5
    assert second.timestamp == T0 + WINDOW * 3


def test_packets_without_time_are_ignored():
    assert _findings([*_spam(THRESHOLD - 1), _packet(dst=_server(500), epoch_time=0.0)]) == []
    assert _findings([_packet(dst=_server(i), sport=40000 + i, epoch_time=0.0) for i in range(THRESHOLD)]) == []


def test_ipv6():
    [finding] = _findings(_spam(src="2a00:1450:1::5", server=lambda i: f"2a00:1450:2::{i + 1:x}"))

    assert finding.source == "2a00:1450:1::5"
