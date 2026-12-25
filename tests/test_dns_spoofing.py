# tests/test_dns_spoofing.py
"""Sahte DNS yanıtı kuralı: SEC-DNS-SPOOF-001."""
import random

import pytest

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.dns_spoofing import detect_dns_spoofing

T0 = 1_700_000_000.0
CLIENT, SERVER, NAME = "192.168.1.10", "9.9.9.9", "banka.com"
REAL, FAKE = "93.184.216.34", "192.168.1.66"
LIFETIME, GUESS_WINDOW = config.DNS_SPOOF_REPLY_SECONDS, config.DNS_SPOOF_GUESS_WINDOW_SECONDS
GUESSES, HIGH_COUNT = config.DNS_SPOOF_WRONG_ID_THRESHOLD, config.DNS_SPOOF_HIGH_CONFLICT_COUNT


def _packet(offset, src, dst, sport, dport, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "UDP",
        "application_protocol": "DNS", "length": 90, "src_port": sport, "dst_port": dport, "tcp_flags": None,
        "dns_query_name": NAME, "dns_query_type": "A", "dns_transaction_id": 7,
    }
    return PacketInfo(**(fields | overrides))


def _query(offset=0.0, *, client=CLIENT, server=SERVER, port=40000, txid=7, **overrides) -> PacketInfo:
    return _packet(offset, client, server, port, 53, dns_transaction_id=txid, **overrides)


def _reply(offset=0.0, *ips, client=CLIENT, server=SERVER, port=40000, txid=7, name=NAME, **overrides) -> PacketInfo:
    fields = {
        "dns_transaction_id": txid, "dns_query_name": name, "dns_is_response": True, "dns_rcode": 0,
        "dns_answers": tuple((ip, name) for ip in ips),
    }
    return _packet(offset, server, client, 53, port, **(fields | overrides))


def _findings(*packets) -> list[ThreatFinding]:
    return detect_dns_spoofing(DetectionContext(list(packets)))


def test_conflict_evidence_is_complete():
    packets = [_query(), _reply(0.25, FAKE), _reply(0.5, REAL)]
    random.Random(1).shuffle(packets)

    [finding] = _findings(*packets)

    assert (finding.source, finding.destination, finding.timestamp) == (SERVER, CLIENT, T0 + 0.25)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "spoof_type": "Çelişen yanıt", "distinct_client_count": 1,
        "conflicting_query_count": 1, "inside_answer_count": 1,
        "first_answer": FAKE, "second_answer": REAL,
        "reply_gap_ms": 250.0, "first_seen_epoch": T0 + 0.25, "last_seen_epoch": T0 + 0.5,
        "sampled_queries": [NAME],
    }


def test_missing_name_against_address_is_a_conflict():
    [finding] = _findings(_query(), _reply(0.1, FAKE), _reply(0.2, dns_rcode=3))

    assert finding.evidence["second_answer"] == "ad yok"


def test_same_answer_twice_is_silent():
    assert _findings(_query(), _reply(0.1, REAL), _reply(0.2, REAL)) == []


def test_overlapping_answers_are_silent():
    assert _findings(_query(), _reply(0.1, REAL, "1.1.1.1"), _reply(0.2, "1.1.1.1", "1.0.0.1")) == []


def test_retransmitted_query_may_get_another_cdn_address():
    assert _findings(_query(), _query(1), _reply(1.1, REAL), _reply(1.2, "1.1.1.1")) == []


def test_mirrored_query_is_not_a_retransmission():
    assert len(_findings(_query(), _query(0.001), _reply(0.1, FAKE), _reply(0.2, REAL))) == 1


def test_server_error_is_not_an_answer():
    assert _findings(_query(), _reply(0.1, dns_rcode=2), _reply(0.2, REAL)) == []
    assert _findings(_query(), _reply(0.1), _reply(0.2, REAL)) == []


def test_reply_lifetime_is_exclusive():
    assert _findings(_query(), _reply(0.1, FAKE), _reply(LIFETIME, REAL)) == []
    assert len(_findings(_query(), _reply(0.1, FAKE), _reply(LIFETIME - 0.5, REAL))) == 1


def test_reused_id_starts_a_new_transaction():
    later = LIFETIME * 2
    assert _findings(_query(), _reply(0.1, REAL), _query(later), _reply(later + 0.1, "1.1.1.1")) == []


def test_replies_without_query_are_silent():
    """Kayıt sorgudan sonra başlamışsa kaç kez sorulduğu bilinmez."""
    assert _findings(_reply(0.1, FAKE), _reply(0.2, REAL)) == []


def test_different_types_and_ports_are_separate():
    assert _findings(
        _query(), _query(dns_query_type="AAAA"), _reply(0.1, REAL), _reply(0.2, "2606:4700::1", dns_query_type="AAAA")
    ) == []
    assert _findings(_query(), _query(port=40001), _reply(0.1, REAL), _reply(0.2, "1.1.1.1", port=40001)) == []


def test_provider_intercepting_dns_stays_low():
    """Araya giren sağlayıcı binlerce sorguyu kendi önbelleğinden yanıtlar; iki adres de geneldir."""
    packets = [
        packet for i in range(HIGH_COUNT * 10)
        for packet in (_query(i, txid=i), _reply(i + 0.01, "1.1.1.1", txid=i), _reply(i + 0.1, REAL, txid=i))
    ]
    [finding] = _findings(*packets)
    assert finding.severity is ThreatSeverity.LOW
    assert finding.evidence["inside_answer_count"] == 0


@pytest.mark.parametrize("blocked", ["0.0.0.0", "127.0.0.1", "::1"])
def test_blocking_answer_is_not_a_redirection(blocked):
    [finding] = _findings(_query(), _reply(0.01, blocked), _reply(0.1, REAL))
    assert finding.severity is ThreatSeverity.INFO


def test_public_conflicts_of_one_server_are_one_finding():
    def ask(i, client):
        reply = {"dst_ip": client}
        return _query(i, src_ip=client), _reply(i + 0.01, "1.1.1.1", **reply), _reply(i + 0.1, REAL, **reply)

    [finding] = _findings(*(packet for i in range(HIGH_COUNT) for packet in ask(i, f"192.168.1.{i + 50}")))
    assert (finding.severity, finding.source, finding.destination) == (ThreatSeverity.LOW, SERVER, None)
    assert finding.evidence["distinct_client_count"] == HIGH_COUNT


def test_repeated_conflicts_are_one_high_finding():
    def conflicts(count):
        return [
            packet for i in range(count)
            for packet in (_query(i, txid=i), _reply(i + 0.1, FAKE, txid=i), _reply(i + 0.2, REAL, txid=i))
        ]

    [below] = _findings(*conflicts(HIGH_COUNT - 1))
    [finding] = _findings(*conflicts(HIGH_COUNT))

    assert below.severity is ThreatSeverity.MEDIUM
    assert finding.severity is ThreatSeverity.HIGH
    assert finding.evidence["conflicting_query_count"] == HIGH_COUNT


def _guesses(count=GUESSES, step=0.01) -> list[PacketInfo]:
    return [_reply(0.1 + i * step, FAKE, txid=1000 + i) for i in range(count)]


def test_id_guessing_threshold_and_evidence():
    assert _findings(_query(), *_guesses(GUESSES - 1)) == []

    [finding] = _findings(_query(), *_guesses())

    assert (finding.source, finding.destination, finding.timestamp) == (SERVER, CLIENT, T0 + 0.1)
    assert finding.severity is ThreatSeverity.HIGH
    assert finding.evidence == {
        "spoof_type": "İşlem numarası tahmini", "wrong_id_count": GUESSES, "packet_count": GUESSES,
        "time_window_seconds": GUESS_WINDOW, "first_seen_epoch": T0 + 0.1,
        "last_seen_epoch": T0 + (0.1 + (GUESSES - 1) * 0.01), "sampled_queries": [NAME],
    }


def test_slow_wrong_ids_are_silent():
    assert _findings(_query(), *_guesses(GUESSES * 2, step=GUESS_WINDOW / 4)) == []


def test_one_wrong_id_repeated_is_silent():
    assert _findings(_query(), *(_reply(0.1 + i * 0.01, FAKE, txid=9) for i in range(GUESSES * 2))) == []


def test_partly_captured_queries_are_silent():
    """Sorguların yarısı kaçmış: yanlış numara sayısı görülen sorgu sayısını aşmaz."""
    queries = [_query(i * 0.01, txid=i) for i in range(GUESSES)]
    replies = [_reply(0.5 + i * 0.01, REAL, txid=i) for i in range(GUESSES * 2)]

    assert _findings(*queries, *replies) == []


def test_earlier_busy_traffic_does_not_hide_guessing():
    earlier = [_query(-1000 + i * 0.01, txid=i) for i in range(GUESSES * 3)]

    assert len(_findings(*earlier, _query(), *_guesses())) == 1


def test_reflection_victim_is_silent():
    """Kurban bu adları hiç sormadı; o saldırı SEC-AMPLIFICATION-001'in işidir."""
    assert _findings(*_guesses(GUESSES * 3)) == []


def test_tcp_and_untimed_packets_are_ignored():
    assert _findings(_query(), _reply(0.1, FAKE, transport_protocol="TCP"), _reply(0.2, REAL)) == []
    assert _findings(_query(), _reply(0.1, FAKE, epoch_time=0.0), _reply(0.2, REAL)) == []


def test_ipv6():
    ends = {"client": "2001:db8::5", "server": "2606:4700::1111"}
    [finding] = _findings(_query(**ends), _reply(0.1, "fe80::66", **ends), _reply(0.2, "2606:4700::1", **ends))

    assert finding.destination == ends["client"]


# --- Sahte yanıta gerçek adresi de ekleyen saldırgan: ikinci denetim H16 ---


def test_fake_answer_that_also_lists_the_real_address():
    for first, second in (((FAKE, REAL), (REAL,)), ((REAL,), (REAL, FAKE))):
        [finding] = _findings(_query(), _reply(0.01, *first), _reply(0.02, *second))
        assert finding.severity is ThreatSeverity.MEDIUM and finding.evidence["inside_answer_count"] == 1


def test_overlapping_answers_of_one_kind_are_silent():
    """CDN'in ve iç çözücünün örtüşen yanıtları; engelleyen adres de yönlendirme değildir."""
    for first, second in (((REAL, "8.8.4.4"), (REAL,)), (("10.0.0.1", "10.0.0.2"), ("10.0.0.2",)),
                          ((REAL, "0.0.0.0"), (REAL,))):
        assert _findings(_query(), _reply(0.01, *first), _reply(0.02, *second)) == []
