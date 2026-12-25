# tests/test_audit2_rules.py
"""
İkinci bağımsız denetimin kural bulguları. Her saldırı testinin yanında, aynı izi
bırakabilecek meşru trafik de sınanır.
"""
import random
import re
from pathlib import Path

import pytest
from scapy.all import ICMP, IP, TCP, UDP, CookedLinux, Dot1Q, Ether, IPv6, Raw, fragment, wrpcap

import config
from modules.analysis import analyze
from modules.app_layer.mail_login import ImapLogin, ImapRefusal, read_imap
from modules.app_layer.smb import SmbCommand, SmbMessage, read_smb
from modules.models import PacketInfo, ThreatSeverity
from modules.parser import PCAPParser
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
SERVER, OUTSIDE = "192.168.1.20", "45.70.0.9"
BURST, SPRAY = config.LOGIN_BURST_CONNECTION_THRESHOLD, config.LOGIN_SPRAY_SOURCE_THRESHOLD
LOGON_FAILURE = 0xC000006D


def _packet(offset, src, sport, dst, dport, flags=None, protocol="TCP", **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": protocol,
        "application_protocol": None, "length": 100, "src_port": sport, "dst_port": dport, "tcp_flags": flags,
    }
    return PacketInfo(**(fields | overrides))


def _session(offset, src, sport, dst, dport, *messages) -> list[PacketInfo]:
    """Kurulan ve kapanan bağlantı; `messages`: (istemciden mi, uygulama mesajı)."""
    there, back = (src, sport, dst, dport), (dst, dport, src, sport)
    packets = [
        _packet(offset, *there, "S"), _packet(offset + 0.001, *back, "SA"), _packet(offset + 0.002, *there, "A"),
    ]
    for i, (from_client, app) in enumerate(messages):
        packets.append(_packet(offset + 0.01 * (i + 1), *(there if from_client else back), "PA", app=app))
    return [*packets, _packet(offset + 0.9, *there, "FA"), _packet(offset + 0.901, *back, "FA")]


def _found(packets, rule_id) -> list:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule_id]


def _severities(packets, rule_id) -> list[ThreatSeverity]:
    return [f.severity for f in _found(packets, rule_id)]


def _client(i: int) -> str:
    return f"10.0.{i // 200}.{10 + i % 200}"


# --- SMB ve IMAP parola denemeleri: H3 ---


def _smb_answer(status=LOGON_FAILURE, name="SESSION_SETUP", is_response=True):
    return SmbMessage((SmbCommand(2, name, is_response, status, status >= 0xC0000000, 1, 0),))


def _smb_login(offset, src, sport, status=LOGON_FAILURE):
    return _session(offset, src, sport, SERVER, 445, (False, _smb_answer(0xC0000016)), (False, _smb_answer(status)))


def _imap_login(offset, src, sport, answer=((b"a", False),)):
    messages = [(True, ImapLogin((b"a",)))] + ([(False, ImapRefusal(answer))] if answer else [])
    return _session(offset, src, sport, SERVER, 143, *messages)


@pytest.mark.parametrize("login", [_smb_login, _imap_login])
def test_refused_passwords_are_counted(login):
    def tries(count):
        return [p for i in range(count) for p in login(i, OUTSIDE, 40000 + i)]
    [finding] = _found(tries(BURST), "SEC-LOGIN-BURST-001")
    assert (finding.source, finding.destination, finding.severity) == (OUTSIDE, SERVER, ThreatSeverity.MEDIUM)
    assert (finding.evidence["attempt_count"], finding.evidence["connection_count"]) == (BURST, BURST)
    assert "reddedilen" in finding.description
    assert not _found(tries(BURST - 1), "SEC-LOGIN-BURST-001")


@pytest.mark.parametrize("login", [_smb_login, _imap_login])
def test_refused_passwords_from_many_sources(login):
    def tries(count):
        return [p for i in range(count) for p in login(i, _client(i), 40000)]
    [finding] = _found(tries(SPRAY), "SEC-LOGIN-SPRAY-001")
    assert (finding.source, finding.destination) == ("VARIOUS", SERVER)
    assert finding.evidence["distinct_source_count"] == SPRAY
    assert not _found(tries(SPRAY - 1), "SEC-LOGIN-SPRAY-001")


@pytest.mark.parametrize("session", [
    lambda i, src: _smb_login(i, src, 40000 + i, status=0),
    # Bağlantı parola yüzünden değil başka nedenle reddedildi (NOT_SUPPORTED, ACCESS_DENIED).
    lambda i, src: _smb_login(i, src, 40000 + i, status=0xC00000BB),
    lambda i, src: _session(i, src, 40000 + i, SERVER, 445, (False, _smb_answer(LOGON_FAILURE, "TREE_CONNECT"))),
    lambda i, src: _imap_login(i, src, 40000 + i, answer=None),
    lambda i, src: _imap_login(i, src, 40000 + i, answer=((b"b", False),)),  # olmayan klasör
], ids=["smb-kabul", "smb-desteklenmiyor", "smb-paylaşım", "imap-kabul", "imap-klasör"])
def test_ordinary_file_and_mail_clients_are_silent(session):
    """60 bilgisayarın dosya sunucusuna birer bağlantısı MEDIUM oluyordu."""
    office = [p for i in range(SPRAY * 4) for p in session(i, _client(i))]
    single = [p for i in range(BURST * 2) for p in session(i, _client(1))]
    for packets in (office, single):
        assert not _found(packets, "SEC-LOGIN-SPRAY-001") and not _found(packets, "SEC-LOGIN-BURST-001")


def test_burst_on_one_service_does_not_hide_another():
    ssh = [p for i in range(BURST) for p in _session(i, OUTSIDE, 40000 + i, SERVER, 22)]
    smb = [p for i in range(BURST) for p in _smb_login(i, OUTSIDE, 50000 + i)]
    assert {f.evidence["target_port"] for f in _found(ssh + smb, "SEC-LOGIN-BURST-001")} == {22, 445}


def test_connection_counted_ports_match_their_comment():
    """Yorum "IMAP ve SMB listede YOKTUR" derken liste ikisini de içeriyordu."""
    assert not {139, 143, 445, 993} & set(config.LOGIN_BURST_PORTS)
    source = Path(config.__file__).with_name("traffic.py").read_text(encoding="utf-8")
    comment = re.search(r"# (.*)\nLOGIN_BURST_PORTS", source).group(1)
    assert len(comment.split(",")) == len(config.LOGIN_BURST_PORTS)


def test_smb_status_codes():
    def status(code, flags2=0x4000):
        smb1 = b"\xffSMB\x73" + code.to_bytes(4, "little") + b"\x88" + flags2.to_bytes(2, "little") + bytes(20)
        return read_smb(len(smb1 + bytes(3)).to_bytes(4) + smb1 + bytes(3)).commands[0].refuses_login
    assert status(LOGON_FAILURE) and status(0xC000006A) and status(0x00020002, 0)
    assert not status(0) and not status(0xC0000016) and not status(0xC00000BB)


def test_imap_messages():
    assert read_imap(b"a1 LOGIN ali gizli\r\nA2 authenticate PLAIN\r\n", False) == ImapLogin((b"a1", b"A2"), True)
    assert read_imap(b"a1 SELECT INBOX\r\n", False) is None
    assert read_imap(b"* OK hazir\r\na1 NO kapali\r\n", True) == ImapRefusal(((b"a1", False),))
    assert read_imap(b"a1 NO [AUTHENTICATIONFAILED] x\r\n", True) == ImapRefusal(((b"a1", True),))
    assert read_imap(b"a1 OK NO\r\na1 NOOP\r\n", True) is None
    assert "gizli" not in str(read_imap(b"a1 LOGIN ali gizli\r\n", False))


def _capture(tmp_path, packets, times=None):
    for i, packet in enumerate(packets):
        packet.time = T0 + (times[i] if times else i / 100)
    path = tmp_path / "a.pcap"
    wrpcap(str(path), packets)
    return path


def test_imap_and_ftp_logins_are_read_late_in_a_connection(tmp_path):
    """Tek bağlantıda sürüp giden denemeler; küçük harfli komut da geçerlidir (RFC 959)."""
    there = Ether() / IP(src=OUTSIDE, dst=SERVER)
    back = Ether() / IP(src=SERVER, dst=OUTSIDE)
    packets, seq = [], [1, 1]
    for i in range(BURST):
        imap, ftp = (b"%d login a p\r\n" % i, b"%d NO x\r\n" % i, 143), (b"pass x\r\n", b"530 x\r\n", 21)
        for request, answer, port in (imap, ftp):
            packets.append(there / TCP(sport=40000, dport=port, flags="PA", seq=seq[0]) / request)
            packets.append(back / TCP(sport=port, dport=40000, flags="PA", seq=seq[1]) / answer)
            seq = [seq[0] + len(request), seq[1] + len(answer)]
    found = _found(PCAPParser(_capture(tmp_path, packets)).parse(), "SEC-LOGIN-BURST-001")
    assert {(f.evidence["target_port"], f.evidence["attempt_count"]) for f in found} == {(143, BURST), (21, BURST)}


# --- Her paketin iki kez yakalandığı kayıt: H4 ---


def _ssh_attempts(count, ip=IP):
    """SSH parola denemeleri; her paketin IP kimliği farklıdır."""
    packets = []
    for i in range(count):
        ends = ("192.0.2.7", SERVER) if ip is IP else ("2001:db8::7", "2001:db8::20")
        ident = (lambda n: {"id": n}) if ip is IP else (lambda _n: {})
        client = [(b"", "S", 0), (b"", "A", 1), (b"k" * 1300, "PA", 1), (b"", "FA", 1301)]
        server = [(b"", "SA", 0), (b"n" * 900, "PA", 1), (b"", "FA", 901)]
        for n in range(4):
            data, flags, seq = client[n]
            packets.append(Ether() / ip(src=ends[0], dst=ends[1], **ident(1 + i * 10 + n)) / TCP(
                sport=40000 + i, dport=22, flags=flags, seq=seq) / data)
            if n < 3:
                data, flags, seq = server[n]
                packets.append(Ether() / ip(src=ends[1], dst=ends[0], **ident(1 + i * 10 + n)) / TCP(
                    sport=22, dport=40000 + i, flags=flags, seq=seq) / data)
    return packets


def _routed(packet):
    """Yönlendiricinin öte yanında yakalanan kopya: MAC, VLAN ve TTL değişmiştir."""
    copy = packet.copy()
    del copy[TCP].chksum
    if IP in copy:
        copy[IP].ttl -= 1
        del copy[IP].chksum
    else:
        copy[IPv6].hlim -= 1
    return Ether(src="02:00:00:00:00:09") / Dot1Q(vlan=7) / copy.payload


@pytest.mark.parametrize("ip", [IP, IPv6])
@pytest.mark.parametrize("copy", [lambda p: p.copy(), _routed], ids=["aynı", "yönlendirilmiş"])
def test_mirrored_capture_gives_the_same_findings(tmp_path, ip, copy):
    """Ayna portu bayt sayılarını ikiye katlayınca SSH denemeleri "fazla büyük" sayılıyordu."""
    packets = _ssh_attempts(config.SSH_BURST_CONNECTION_THRESHOLD, ip)
    single = analyze(_capture(tmp_path, packets), use_intel=False)
    [finding] = [f for f in single.findings if f.rule_id == "SEC-LOGIN-BURST-001"]

    doubled = [p for packet in packets for p in (packet, copy(packet))]
    times = [i / 100 + gap for i in range(len(packets)) for gap in (0, 0.001)]
    mirrored = analyze(_capture(tmp_path, doubled, times), use_intel=False)
    assert mirrored.findings == single.findings and finding in mirrored.findings
    statistics = mirrored.statistics
    assert (statistics.duplicate_packets, statistics.total_packets) == (len(packets), len(packets))
    # Delil eksik işlenmedi: not düşülmez, sayı özet bölümünde durur.
    assert statistics.capture_notes == [] and single.statistics.duplicate_packets == 0


def _kept(tmp_path, packets, times=None):
    parser = PCAPParser(_capture(tmp_path, packets, times))
    kept = parser.parse()
    assert len(kept) + parser.duplicate_packets == len(packets)
    return len(kept)


@pytest.mark.parametrize(("pairs", "kept"), [(9, 18), (10, 10)])
def test_a_few_identical_packets_do_not_prove_a_mirror(tmp_path, pairs, kept):
    single = [Ether() / IP(src=OUTSIDE, dst=SERVER, id=i) / UDP() / bytes([i]) for i in range(pairs)]
    packets = [p for packet in single for p in (packet, packet.copy())]
    assert _kept(tmp_path, packets, [i / 5000 for i in range(len(packets))]) == kept


def test_what_is_not_a_mirror_copy_is_kept(tmp_path):
    base = Ether() / IP(src=OUTSIDE, dst=SERVER, id=7)
    # Aynı paketi basan sel aracı: kopya sayılsaydı sel yarıya inerdi.
    assert _kept(tmp_path, [base / ICMP() / b"x" for _ in range(400)], [i / 5000 for i in range(400)]) == 400
    # Gerçek yeniden iletim: yeni IP kimliği ya da geç gelen aynı paket.
    data = [Ether() / IP(src=OUTSIDE, dst=SERVER, id=i) / TCP(seq=i // 2) / b"x" for i in range(100)]
    assert _kept(tmp_path, data, [i / 5000 for i in range(100)]) == 100
    late = [Ether() / IP(src=OUTSIDE, dst=SERVER, id=i // 2) / TCP(seq=i // 2) / b"x" for i in range(100)]
    assert _kept(tmp_path, late, [i * 0.2 for i in range(100)]) == 100
    # Başlığı ve sağlaması aynı, içeriği farklı paket: kopya sanılsa saldırı gizlenirdi.
    forged = [
        Ether() / IP(src=OUTSIDE, dst=SERVER, id=i // 2) / TCP(seq=i // 2, chksum=1) / (b"a" * 40 + bytes([i % 2]))
        for i in range(100)
    ]
    assert _kept(tmp_path, forged, [i / 5000 for i in range(100)]) == 100


def test_occasional_duplicates_are_kept(tmp_path):
    """Kopya payı düşükse yakalama düzeni değildir; tek tük tekrar olduğu gibi kalır."""
    packets = [Ether() / IP(src=OUTSIDE, dst=SERVER, id=i) / UDP() / bytes([i]) for i in range(100)]
    some = [p for i, packet in enumerate(packets) for p in ([packet, packet.copy()] if i % 5 == 0 else [packet])]
    assert _kept(tmp_path, some, [i / 5000 for i in range(len(some))]) == 120


def test_only_the_mirrored_direction_is_reduced(tmp_path):
    """Köprülenmiş sanal makinede yalnız giden paketler iki kez yazılır."""
    out = [Ether() / IP(src=SERVER, dst=OUTSIDE, id=i) / UDP() / bytes([i]) for i in range(40)]
    back = [Ether() / IP(src=OUTSIDE, dst=SERVER, id=i) / UDP() / bytes([i]) for i in range(200)]
    packets = [p for packet in out for p in (packet, packet.copy())] + back
    assert _kept(tmp_path, packets, [i / 5000 for i in range(280)]) == 240


def test_copies_of_fragments_and_cooked_frames(tmp_path):
    parts = [
        part for i in range(1, 30)
        for part in fragment(IP(src=OUTSIDE, dst=SERVER, id=i) / UDP(sport=1, dport=2) / Raw(b"A" * 40), 24)
    ]
    packets = [CookedLinux(proto=0x800) / part for part in parts for _ in (0, 1)]
    parser = PCAPParser(_capture(tmp_path, packets, [i / 5000 for i in range(len(packets))]))
    assert len(parser.parse()) == len(parts)
    assert parser.capture_notes == []


def test_copy_detector_survives_noise(tmp_path):
    noise = random.Random(5)
    frames = [Raw(noise.randbytes(noise.randrange(1, 90))) for _ in range(500)]
    headers = [Ether(type=noise.choice([0x800, 0x86DD, 0x8100])) / frame for frame in frames]
    assert _kept(tmp_path, [p for header in headers for p in (header, header.copy())]) >= 500


# --- UDP ile sızdırma: H8 ---


def _upload(sport, dport=40000, start=10.0, megabytes=80):
    size, count = 60_000, megabytes * 1_000_000 // 60_000
    return [
        _packet(start + i * 60 / count, SERVER, sport, OUTSIDE, dport, protocol="UDP", length=size)
        for i in range(count)
    ]


OTHER = [_packet(0, SERVER, 5353, "224.0.0.251", 5353, protocol="UDP")]


@pytest.mark.parametrize("sport", [53, 123, 443, 1000])
def test_udp_upload_started_inside_is_critical(sport):
    """Kaynak portu 1024'ün altında diye LOW oluyor, rapor "bağlantıyı dış adres açtı" diyordu."""
    [finding] = _found(OTHER + _upload(sport), "SEC-EXFIL-001")
    assert finding.severity is ThreatSeverity.CRITICAL
    assert "dış adres açtı" not in finding.description


def test_udp_download_from_our_server_is_low():
    request = [_packet(9, OUTSIDE, 40000, SERVER, 443, protocol="UDP")]
    [finding] = _found(OTHER + request + _upload(443), "SEC-EXFIL-001")
    assert finding.severity is ThreatSeverity.LOW and "dış adres açtı" in finding.description


@pytest.mark.parametrize(("sport", "severity"), [(443, ThreatSeverity.LOW), (53, ThreatSeverity.CRITICAL)])
def test_udp_flow_already_underway(sport, severity):
    """Kayıt başladığında akan QUIC yanıtı olabilir; DNS sunucusu ise bu kadar veri göndermez."""
    [finding] = _found(OTHER + _upload(sport, start=0.1), "SEC-EXFIL-001")
    assert finding.severity is severity
    assert "dış adres açtı" not in finding.description  # bilinmeyen, bilinir gibi yazılmaz
