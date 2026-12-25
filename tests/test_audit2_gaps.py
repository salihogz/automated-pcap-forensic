# tests/test_audit2_gaps.py
"""
İkinci denetimin bilerek konan hatalarla bulduğu test boşlukları (rapor bölüm 8). Her test,
o hata kodda kalsaydı sessizce ölecek ya da yanlış konuşacak bir davranışı sabitler.
"""
import pytest

import config
from modules.app_layer.dns_header import DnsHeader
from modules.app_layer.ftp import LOGIN_PORTS, LoginCommand, read_login_command
from modules.app_layer.http import read_http
from modules.app_layer.smb import SmbCommand, SmbMessage
from modules.models import PacketInfo, ThreatSeverity
from modules.rules import exposed_services
from modules.statistics import build_general_statistics
from modules.threat_detector import ThreatDetector
from tests.test_app_kerberos import _reply
from tests.test_app_kerberos import read_kerberos as read_ticket

T0 = 1_700_000_000.0
SERVER, CLIENT, OUTSIDE = "192.168.1.20", "192.168.1.10", "45.70.0.9"


def _packet(offset, src, sport, dst, dport, flags=None, protocol="TCP", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": protocol,
        "application_protocol": None, "length": 100, "src_port": sport, "dst_port": dport, "tcp_flags": flags,
    }
    return PacketInfo(**(fields | overrides))


def _found(packets, rule_id) -> list:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule_id]


def test_only_the_password_command_is_a_login():
    assert read_login_command(b"PASS gizli\r\n") == read_login_command(b"pass gizli\r\n") == LoginCommand()
    assert not read_login_command(b"USER ali\r\n").sends_password
    for line in (b"PASV\r\n", b"PASSWORD x\r\n", b"PASS", b"", b"RETR a\r\n"):
        assert read_login_command(line) is None
    assert {21, 110, 2121} == LOGIN_PORTS


@pytest.mark.parametrize("port", [21, 110])
def test_repeated_passwords_in_one_connection_name_both_ends(port):
    def tries(count, src=CLIENT, start=0.0):
        return [_packet(start + i, src, 40000, SERVER, port, "PA", app=LoginCommand()) for i in range(count)]
    limit = config.LOGIN_BURST_CONNECTION_THRESHOLD
    [finding] = _found(tries(limit), "SEC-LOGIN-BURST-001")
    assert (finding.source, finding.destination) == (CLIENT, SERVER)
    # Eşiğe ancak iki kaynak birlikte ulaşıyorsa ikisi de susar.
    assert not _found(tries(limit - 1) + tries(limit - 1, OUTSIDE), "SEC-LOGIN-BURST-001")


def test_connections_already_reported_are_not_reported_again_by_password():
    packets = []
    for i in range(config.LOGIN_BURST_CONNECTION_THRESHOLD):
        there, back = (CLIENT, 40000 + i, SERVER, 21), (SERVER, 21, CLIENT, 40000 + i)
        packets += [
            _packet(i, *there, "S"), _packet(i + 0.01, *back, "SA"), _packet(i + 0.02, *there, "A"),
            _packet(i + 0.03, *there, "PA", app=LoginCommand()), _packet(i + 0.04, *back, "PA"),
            _packet(i + 0.05, *there, "FA"), _packet(i + 0.06, *back, "FA"),
        ]
    assert len(_found(packets, "SEC-LOGIN-BURST-001")) == 1


def test_as_rep_is_read_from_real_bytes():
    message = read_ticket(_reply(11, reply_etype=23))
    assert (message.message_type, message.reply_etype, message.client_name) == ("AS-REP", 23, "ali")


def _icmp6(count, kind, src=OUTSIDE, dst=SERVER, start=0.0):
    six = {OUTSIDE: "2a00::9", SERVER: "fd00::20"}
    return [
        _packet(start + i * 0.001, six[src], None, six[dst], None, protocol="ICMPv6", icmp_type=kind)
        for i in range(count)
    ]


def test_icmpv6_replies_and_errors_use_their_own_types():
    count = config.ICMP_FLOOD_PACKET_THRESHOLD
    assert _found(_icmp6(count, 129), "SEC-ICMP-FLOOD-001")
    asked = _icmp6(count, 128, SERVER, OUTSIDE)
    reported = _found(asked + _icmp6(count, 129, start=0.0005), "SEC-ICMP-FLOOD-001")
    assert [f.source for f in reported] == ["fd00::20"]  # soran bildirilir, yanıtlayan değil
    # Yönlendirme (137) hata iletisidir: karşılıksız denemeleri olan hedefe gelmesi olağandır.
    attempts = [_packet(i * 0.001, "fd00::20", 4000 + i, "2a00::9", 9, "S") for i in range(count)]
    assert not _found(attempts + _icmp6(count, 137), "SEC-ICMP-FLOOD-001")
    assert _found(_icmp6(count, 137), "SEC-ICMP-FLOOD-001")


def test_every_exposed_port_is_named_after_its_service():
    names = exposed_services._SERVICE_NAMES
    assert set(names) == set(config.EXPOSED_DATABASE_PORTS) | set(config.EXPOSED_REMOTE_PORTS)
    assert (names[11211], names[27017], names[3389], names[445]) == ("Memcached", "MongoDB", "RDP", "SMB")


def test_dns_header_from_another_port_is_not_mdns():
    """Sıradan bir DNS sunucusu herkese çok sayıda ad çözer; bu zehirleme değildir."""
    def answers(port):
        return [
            _packet(i, SERVER, port, CLIENT, 50000, protocol="UDP",
                    app=DnsHeader(7, True, 0, "", 0, f"makine{i}.local", (SERVER,), 30))
            for i in range(config.NAME_POISON_MDNS_NAME_THRESHOLD)
        ]
    assert _found(answers(5353), "SEC-LLMNR-POISON-001")
    assert not _found(answers(53), "SEC-LLMNR-POISON-001")


def _upload_posts(count):
    raw = b"POST /uploads/a.php HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\nx=1"
    accepted = read_http(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    return [
        packet for i in range(count) for packet in (
            _packet(i, OUTSIDE, 40000 + i, SERVER, 80, "PA", app=read_http(raw)),
            _packet(i + 0.1, SERVER, 80, OUTSIDE, 40000 + i, "PA", app=accepted),
        )
    ]


def test_group_below_the_upload_threshold_does_not_crash_the_rule():
    detector = ThreatDetector()
    findings = detector.detect(_upload_posts(config.WEBSHELL_UPLOAD_POST_THRESHOLD - 1))
    assert not detector.failed_rules and not [f for f in findings if f.rule_id == "SEC-WEBSHELL-001"]
    assert _found(_upload_posts(config.WEBSHELL_UPLOAD_POST_THRESHOLD), "SEC-WEBSHELL-001")


def test_directories_are_not_encrypted_files():
    def renames(is_directory):
        return [
            _packet(i * 0.1, CLIENT, 50000, SERVER, 445, "PA", app=SmbMessage((
                SmbCommand(2, "RENAME", False, 0, False, i, 5, path=f"d/rapor{i}.docx.kilit",
                           is_directory=is_directory),
            )))
            for i in range(config.RANSOMWARE_RENAME_THRESHOLD)
        ]
    assert _found(renames(False), "SEC-RANSOMWARE-SMB-001")
    assert not _found(renames(True), "SEC-RANSOMWARE-SMB-001")


def test_tcp_port_statistics_count_both_ends():
    statistics = build_general_statistics([_packet(0, CLIENT, 40000, SERVER, 443)])
    assert dict(statistics.top_tcp_ports) == {40000: 1, 443: 1}
    statistics = build_general_statistics([_packet(0, CLIENT, 40000, SERVER, 443, protocol="UDP")])
    assert dict(statistics.top_udp_ports) == {40000: 1, 443: 1}


def test_old_dns_query_does_not_judge_a_late_answer():
    """İşlem numarası 65.536 değerlidir; dakikalar sonra gelen yanıt başka bir sorgunundur."""
    def packet(offset, answer=None):
        ends = ("8.8.8.8", 53, CLIENT, 40000) if answer else (CLIENT, 40000, "8.8.8.8", 53)
        return _packet(
            offset, *ends, protocol="UDP", application_protocol="DNS", dns_query_name="banka.com",
            dns_query_type="A", dns_transaction_id=7, dns_is_response=bool(answer), dns_rcode=0,
            dns_answers=((answer, "banka.com"),) if answer else (),
        )
    real, fake = "93.184.216.34", "192.168.1.66"
    late = config.DNS_SPOOF_REPLY_SECONDS
    [finding] = _found([packet(0), packet(0.01, real), packet(late - 0.01, fake)], "SEC-DNS-SPOOF-001")
    assert finding.severity is ThreatSeverity.MEDIUM
    assert not _found([packet(0), packet(0.01, real), packet(late, fake)], "SEC-DNS-SPOOF-001")
