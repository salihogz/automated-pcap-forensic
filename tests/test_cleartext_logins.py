# tests/test_cleartext_logins.py
"""FTP, POP3, IMAP, SMTP ve Telnet'te açık parola: SEC-CLEARTEXT-CRED-001 (2. denetim T7)."""
import pytest

import config
from modules.app_layer.ftp import LoginCommand, read_login_command
from modules.app_layer.reader import AppReader
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER, OTHER = "192.168.1.10", "192.168.1.20", "192.168.1.30"
SECRET = "Gizli99"
C, S = True, False


def _talk(port, *lines, client=CLIENT, server=SERVER, sport=40000, start=0.0) -> list[PacketInfo]:
    """(istemciden mi, yük) satırlarını gerçek okuyucudan geçirir."""
    reader, packets, sequence = AppReader(), [], {C: 1, S: 1}
    for index, (from_client, payload) in enumerate(lines):
        ends = (client, sport, server, port) if from_client else (server, port, client, sport)
        assert reader.wants("TCP", *ends, payload[0]) or reader.read_tcp(*ends, 1, payload) is None
        app = reader.read_tcp(*ends, sequence[from_client], payload)
        sequence[from_client] += len(payload)
        packets.append(PacketInfo(
            index + 1, T0 + start + index, ends[0], ends[2], ":" in client, "IPv4", "TCP", None, 54 + len(payload),
            ends[1], ends[3], "PA", app=app,
        ))
    return packets


def _findings(packets, rule="SEC-CLEARTEXT-CRED-001") -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule]


FTP = (
    (S, b"220 hazir\r\n"), (C, b"USER ali\r\n"), (S, b"331 parola\r\n"), (C, b"PASS Gizli99\r\n"), (S, b"230 ok\r\n"),
)
TELNET = (
    (S, b"\xff\xfd\x18\xff\xfd\x20"), (C, b"\xff\xfb\x18"), (S, b"\r\nsunucu login: "), (C, b"a"), (S, b"a"),
    (C, b"\r\0"),
    (S, b"\r\nPassword: "), (C, b"G"), (C, b"i"), (C, b"\r\0"),
)


@pytest.mark.parametrize(("port", "lines", "service", "place", "packet_id"), [
    (21, FTP, "FTP", "PASS komutu", 4),
    (21, [(C, b"user ali\r\npass Gizli99\r\n")], "FTP", "PASS komutu", 1),
    (110, [(S, b"+OK\r\n"), (C, b"USER ali\r\n"), (S, b"+OK\r\n"), (C, b"PASS Gizli99\r\n")], "POP3", "PASS komutu", 4),
    (110, [(C, b"AUTH PLAIN\r\n"), (S, b"+ \r\n"), (C, b"AGFsaQBHaXpsaTk5\r\n")], "POP3", "AUTH komutu", 2),
    (143, [(C, b"a1 LOGIN ali Gizli99\r\n"), (S, b"a1 OK\r\n")], "IMAP", "LOGIN komutu", 1),
    (143, [(C, b'a1 login "ali" "Gizli99"\r\n')], "IMAP", "LOGIN komutu", 1),
    (143, [(C, b"a1 AUTHENTICATE PLAIN\r\n"), (S, b"+ \r\n"), (C, b"AGFsaQBHaXpsaTk5\r\n")], "IMAP", "AUTH komutu", 2),
    (143, [(C, b"a1 AUTHENTICATE PLAIN AGFsaQBHaXpsaTk5\r\n")], "IMAP", "LOGIN komutu", 1),
    (25, [(C, b"EHLO x\r\n"), (S, b"250 AUTH PLAIN\r\n"), (C, b"AUTH PLAIN AGFsaQBHaXpsaTk5\r\n")],
     "SMTP", "AUTH komutu", 3),
    (587, [(C, b"auth login\r\n"), (S, b"334 VXNlcm5hbWU6\r\n"), (C, b"YWxp\r\n"), (S, b"334 UGFzc3dvcmQ6\r\n")],
     "SMTP", "AUTH komutu", 2),
    (587, [(C, b"AUTH LOGIN YWxp\r\n"), (S, b"334 UGFzc3dvcmQ6\r\n")], "SMTP", "AUTH komutu", 2),
    (23, TELNET, "Telnet", "parola sorusuna yazılan yanıt", 8),
    (23, [(S, "Kullanıcı şifresi: ".encode()), (C, b"Gizli99\r\n")], "Telnet", "parola sorusuna yazılan yanıt", 2),
])
def test_password_is_reported_once_and_never_stored(port, lines, service, place, packet_id):
    packets = _talk(port, *lines)

    [finding] = _findings(packets)

    assert (finding.severity, finding.source, finding.destination) == (ThreatSeverity.MEDIUM, CLIENT, SERVER)
    assert finding.evidence["credential_places"] == [place]
    assert (finding.evidence["request_count"], finding.evidence["target_port"]) == (1, port)
    assert finding.evidence["sampled_packet_ids"] == [packet_id]
    assert f"{service} servisine" in finding.description
    stored = f"{packets}{finding}"
    for secret in (SECRET, "AGFsaQBHaXpsaTk5", "YWxp", "'ali'"):
        assert secret not in stored


@pytest.mark.parametrize(("port", "lines"), [
    (21, [(C, b"USER anonymous\r\n"), (S, b"331\r\n"), (C, b"PASS ad@ornek.com\r\n")]),
    (21, [(C, b"USER ftp\r\nPASS x\r\n")]),
    (21, [(C, b"USER ali\r\n"), (S, b"530 TLS gerekli\r\n")]),
    (25, [(C, b"AUTH LOGIN\r\n"), (S, b"538 sifreleme gerekli\r\n")]),
    (25, [(C, b"AUTH CRAM-MD5\r\n"), (S, b"334 PDE4OTYuNjk3MTcw\r\n")]),
    (25, [(C, b"AUTH NTLM TlRMTVNTUAAB\r\n"), (S, b"334 TlRM\r\n")]),
    (25, [(C, b"Merhaba, AUTH PLAIN hakkinda\r\n"), (S, b"250 ok\r\n")]),
    (143, [(C, b"a1 AUTHENTICATE GSSAPI\r\n"), (S, b"+ \r\n")]),
    (143, [(C, b"a1 IDLE\r\n"), (S, b"+ idling\r\n")]),
    (23, [(S, b"login: "), (C, b"ali\r\n"), (S, b"Last login: Mon\r\n$ "), (C, b"ls\r\n")]),
    (23, [(S, b"Password: "), (C, b"\r\0"), (S, b"\r\nlogin: "), (C, b"ali\r\n")]),
    (23, [(S, b"Password: "), (C, b"\xff\xfb\x01")]),
    (8021, [(C, b"PASS Gizli99\r\n")]),
])
def test_logins_that_reveal_no_password_are_silent(port, lines):
    assert _findings(_talk(port, *lines)) == []


@pytest.mark.parametrize("payload", [
    b"USER anonymous\r\nPASS x\r\nUSER ali\r\nPASS Gizli99\r\n",
    b"USER ali\r\nPASS Gizli99\r\nUSER anonymous\r\nPASS x\r\n",
])
def test_anonymous_login_does_not_hide_another_account(payload):
    assert len(_findings(_talk(21, (C, payload)))) == 1


def test_account_change_and_new_connection_reset_the_anonymous_state():
    lines = (C, b"USER anonymous\r\n"), (C, b"PASS x\r\n"), (C, b"USER ali\r\n"), (C, b"PASS Gizli99\r\n")
    [finding] = _findings(_talk(21, *lines))
    assert finding.evidence["request_count"] == 1
    # Başka bağlantının anonim girişi bu bağlantıyı örtmez.
    packets = _talk(21, *lines[:2]) + _talk(21, (C, b"PASS Gizli99\r\n"), sport=40001, start=10)
    assert len(_findings(packets)) == 1


def test_services_are_separate_events_and_clients_are_counted():
    packets = _talk(21, *FTP) + _talk(21, *FTP, client=OTHER, start=20) + _talk(23, *TELNET, start=40)

    ftp, telnet = _findings(packets)

    assert (ftp.source, ftp.evidence["distinct_source_count"], ftp.evidence["request_count"]) == ("VARIOUS", 2, 2)
    assert (telnet.source, telnet.evidence["target_port"]) == (CLIENT, 23)


def test_user_names_are_not_counted_as_password_attempts():
    names = [(C, b"USER ali\r\n")] * config.LOGIN_BURST_CONNECTION_THRESHOLD

    assert _findings(_talk(21, *names), "SEC-LOGIN-BURST-001") == []
    passwords = [(C, b"PASS x\r\n")] * config.LOGIN_BURST_CONNECTION_THRESHOLD
    assert len(_findings(_talk(21, *passwords), "SEC-LOGIN-BURST-001")) == 1


@pytest.mark.parametrize(("payload", "expected"), [
    (b"USER anonymous\r\n", LoginCommand("USER", True)), (b"USER ali\r\n", LoginCommand("USER", False)),
    (b"PASS x\r\n", LoginCommand("PASS", None)), (b"USER FTP\r\nPASS x\r\n", LoginCommand("PASS", True)),
    (b"", None), (b"USER", None), (b"RETR PASS x\r\n", None),
])
def test_ftp_command_reader(payload, expected):
    assert read_login_command(payload) == expected
