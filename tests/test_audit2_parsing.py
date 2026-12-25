# tests/test_audit2_parsing.py
"""
İkinci bağımsız denetimin ayrıştırma bulguları: saldırganın isteğini taşıma katmanında
bölerek, ters sırada göndererek ya da sarmalayarak raporu sessizce TEMİZ yapabildiği yerler.

Her kaçış testinin yanında, aynı yolu kullanan meşru trafik de sınanır.
"""
import gzip
import random
import struct
import tracemalloc

import pytest
from scapy.all import (
    ASN1_OID,
    DNS,
    DNSRR,
    IP,
    TCP,
    UDP,
    Dot1Q,
    Ether,
    IPv6,
    IPv6ExtHdrFragment,
    Raw,
    fragment,
    fragment6,
    wrpcap,
)
from scapy.layers.snmp import SNMP, SNMPnext, SNMPvarbind

from modules.app_layer.http import MAX_BODY, HttpMessage, read_http
from modules.app_layer.message_streams import MAX_BUFFER
from modules.app_layer.reader import AppReader
from modules.app_layer.segments import has_valid_checksum
from modules.app_layer.snmp import SnmpMessage
from modules.ip_fragments import FragmentAssembler
from modules.parser import PCAPParser
from modules.scapy_layers import dissect
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.10", "192.168.1.20"
ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
ISN = 1000
ATTACK = b"GET /p?id=1%27%20UNION%20SELECT%201,2--%20- HTTP/1.1\r\nHost: site.com\r\n\r\n"
CLEAN = b"GET /p?id=12345678901234567890123456789012 HTTP/1.1\r\nHost: site.com\r\n\r\n"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def _segment(offset, payload=b"", flags="PA", port=40000, dport=80, isn=ISN, bad=False, back=False):
    """İstemcinin (ya da `back` ile sunucunun) akışındaki `offset`inci bayttan başlayan parça."""
    ends = (SERVER, CLIENT, dport, port) if back else (CLIENT, SERVER, port, dport)
    tcp = TCP(sport=ends[2], dport=ends[3], flags=flags, seq=(isn + 1 + offset) % 2**32)
    if bad:
        tcp.chksum = 1
    return ETHER / IP(src=ends[0], dst=ends[1]) / tcp / payload


def _syn(**overrides):
    return _segment(-1, flags="S", **overrides)


def _parse(tmp_path, packets):
    for i, packet in enumerate(packets):
        packet.time = T0 + i / 1000
    path = tmp_path / "a.pcap"
    wrpcap(str(path), packets)
    parser = PCAPParser(path)
    return parser.parse(), parser.capture_notes


def _targets(packets):
    """Kayıttaki bütün istek hedefleri, geldikleri paketin sırasıyla."""
    messages = [p.app for p in packets if isinstance(p.app, HttpMessage) and not p.app.is_response]
    return [message.target for app in messages for message in (app, *getattr(app, "followers", ()))]


def _rules(packets, rule_id):
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == rule_id]


# --- Sıra: H2, H10 ---


@pytest.mark.parametrize("body", [b"", b"user=a&note=1' UNION SELECT 1,2-- "], ids=["GET", "POST"])
def test_second_segment_first_equals_the_whole_request(tmp_path, body):
    """H2: ikinci parça önce gelince istek hiç okunmuyordu."""
    data = b"POST /x HTTP/1.1\r\nHost: site.com\r\nContent-Length: %d\r\n\r\n" % len(body) + body if body else ATTACK
    whole = read_http(data)
    sessions = [
        [_syn(port=port), _segment(cut, data[cut:], port=port), _segment(0, data[:cut], port=port)]
        for port, cut in enumerate(range(1, len(data)), 20000)
    ]
    packets, notes = _parse(tmp_path, [packet for session in sessions for packet in session])
    # İstek, ilk baytını taşıyan pakete yazılır.
    assert [packets[i].app for i in range(2, len(packets), 3)] == [whole] * len(sessions)
    assert notes == []


def test_later_request_on_a_kept_connection_may_arrive_out_of_order(tmp_path):
    second = ATTACK
    start = len(CLEAN)
    packets, _ = _parse(tmp_path, [
        _syn(), _segment(0, CLEAN), _segment(start + 30, second[30:]), _segment(start, second[:30]),
    ])
    assert _targets(packets) == [read_http(CLEAN).target, read_http(ATTACK).target]


def test_lost_packet_does_not_swallow_the_requests_after_it(tmp_path):
    """Yakalamada kaybolan paket sırasız gelen parça gibi görünür; ardındaki istekler yine okunmalı."""
    packets, _ = _parse(tmp_path, [_syn()] + [_segment(100 + i * len(CLEAN), CLEAN) for i in range(80)])
    assert len(_targets(packets)) == 80
    half = len(ATTACK) // 2
    packets, _ = _parse(tmp_path, [_syn(), _segment(100, ATTACK[:half]), _segment(100 + half, ATTACK[half:])])
    assert _targets(packets) == [read_http(ATTACK).target]


def test_reused_port_after_a_reset_is_a_new_connection(tmp_path):
    """H10: yarım istek ve RST'den sonra yeni bağlantının isteği "eski yeniden iletim" sanılıyordu."""
    packets, _ = _parse(tmp_path, [
        _syn(), _segment(0, CLEAN[:40]), _segment(40, flags="R"), _syn(isn=5000), _segment(0, ATTACK, isn=5000),
    ])
    assert read_http(ATTACK).target in _targets(packets)


def test_forged_syn_does_not_hide_the_rest_of_a_request(tmp_path):
    """Yeni SYN'e tanınan ayrıcalık, araya sahte SYN sokarak isteği yarım bırakmaya yaramamalı."""
    for isn in (5000, ISN + 20, ISN + 45):
        packets, _ = _parse(tmp_path, [
            _syn(), _segment(0, ATTACK[:40]), _syn(isn=isn), _segment(40, ATTACK[40:]),
        ])
        assert _targets(packets) == [read_http(ATTACK).target], isn


def test_data_in_the_syn_is_read(tmp_path):
    packets, _ = _parse(tmp_path, [_segment(-1, ATTACK[:30], flags="S"), _segment(30, ATTACK[30:])])
    assert _targets(packets) == [read_http(ATTACK).target]


# --- Mesaj sınırı: H9, H11, H12, H20 ---


@pytest.mark.parametrize("segments", [[b"\r\n" + ATTACK], [b"\r\n", ATTACK], [b"\r\n\r\n" + ATTACK[:9], ATTACK[9:]]])
def test_blank_lines_before_a_request_are_skipped(tmp_path, segments):
    """H9: sunucular isteğin önündeki boş satırı yok sayar (RFC 9112 2.2)."""
    offsets = [sum(map(len, segments[:i])) for i in range(len(segments))]
    packets, _ = _parse(tmp_path, [_syn(), *map(_segment, offsets, segments, strict=True)])
    assert _targets(packets) == [read_http(ATTACK).target]


def test_pipelined_requests_are_all_read_and_keep_their_own_evidence(tmp_path):
    """H11: yalnız ilk istek okunuyor, saldırı ona ait gövde gibi yazılıyordu."""
    post = b"POST /t HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\na=1"
    data = CLEAN + post + ATTACK + CLEAN
    for cut in (len(data), 20, len(CLEAN) + 60, len(CLEAN + post) + 5):
        pieces = [_segment(0, data[:cut])] + ([_segment(cut, data[cut:])] if cut < len(data) else [])
        packets, _ = _parse(tmp_path, [_syn(), *pieces])
        assert _targets(packets) == [read_http(m).target for m in (CLEAN, post, ATTACK, CLEAN)], cut
        [finding] = _rules(packets, "SEC-SQLI-001")
        assert finding.evidence["request_count"] == 1
        assert finding.evidence["sampled_requests"][0].startswith("GET /p [sorgu]")


def test_body_containing_a_request_is_not_a_request(tmp_path):
    body = b"metin=\r\n" + ATTACK
    head = b"POST /t HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n" % len(body)
    packets, _ = _parse(tmp_path, [_syn(), _segment(0, head + body), _segment(len(head + body), CLEAN)])
    assert _targets(packets) == ["/t", read_http(CLEAN).target]


def test_pipelined_answers_are_paired_only_when_all_arrived(tmp_path):
    missing = b"HTTP/1.1 404 Yok\r\nContent-Length: 0\r\n\r\n"
    requests = b"".join(b"GET /gizli%d HTTP/1.1\r\nHost: a\r\n\r\n" % i for i in range(40))
    packets, _ = _parse(tmp_path, [_syn(), _segment(0, requests), _segment(0, missing * 40, back=True)])
    [finding] = _rules(packets, "SEC-WEB-SCAN-001")
    assert finding.evidence["missing_path_count"] == 40
    # Bir yanıt eksikse hangisinin hangi isteğe ait olduğu bilinemez, ama 39 adresin yok olduğu kesindir.
    packets, _ = _parse(tmp_path, [_syn(), _segment(0, requests), _segment(0, missing * 39, back=True)])
    [finding] = _rules(packets, "SEC-WEB-SCAN-001")
    assert finding.evidence["missing_path_count"] == 39
    assert "bilinmiyor" in finding.description


def _login(password=b"x"):
    body = b"user=a&password=" + password
    return b"POST /giris HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n" % len(body) + body


def test_pipelined_passwords_count_but_retransmitted_ones_do_not(tmp_path):
    """H11 ve H20: tek paketteki 30 deneme görülmüyor, yeniden iletilen 11 deneme 22 sayılıyordu."""
    packets, _ = _parse(tmp_path, [_syn(), _segment(0, _login() * 30)])
    [finding] = _rules(packets, "SEC-WEB-LOGIN-001")
    assert finding.evidence["attempt_count"] == 30

    login, session, sent, received = _login(), [_syn()], 0, 0
    for _ in range(11):
        session += [
            _segment(sent, login), _segment(received, OK, back=True), _segment(sent, login),
            _segment(received, OK, back=True),
        ]
        sent, received = sent + len(login), received + len(OK)
    packets, _ = _parse(tmp_path, session)
    assert len(_targets(packets)) == 11
    assert _rules(packets, "SEC-WEB-LOGIN-001") == []


def _chunked(*parts):
    return b"".join(b"%x\r\n%s\r\n" % (len(part), part) for part in parts) + b"0\r\n\r\n"


def test_chunked_and_compressed_bodies_are_decoded(tmp_path):
    """H12: bölünen anahtar kelime ve 1 baytlık ilk parçayla gelen program görünmüyordu."""
    head = b"POST /p HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
    body = b"id=1' UNION SELECT 1,2-- "
    message = head + _chunked(b"id=1' UNI", b"ON SEL", b"ECT 1,2-- ")
    packets, _ = _parse(tmp_path, [_syn(), _segment(0, message + CLEAN)])
    assert packets[1].app.body_start == body.decode()
    assert _targets(packets) == ["/p", read_http(CLEAN).target]

    for packed in (gzip.compress(body), body):  # yanlış bildirilen kodlama gövdeyi kaybettirmez
        zipped = b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(packed)
        assert read_http(zipped + packed).body_start == body.decode()

    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    program = b"MZ\x90\x00\x03\x00\x00\x00"
    assert read_http(head + _chunked(program[:1], program[1:] + b"\x04")).body_magic == program


def test_compressed_bomb_is_not_expanded():
    bomb = gzip.compress(bytes(50_000_000))
    tracemalloc.start()
    message = read_http(b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Encoding: gzip\r\n\r\n" + bomb)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert len(message.body_start) == MAX_BODY * 4  # "\x00" kaçışlı yazılır
    assert peak < 1_000_000


# --- Çelişen parçalar: H13 ---


def test_segment_the_receiver_would_drop_does_not_win(tmp_path):
    """H13: hatalı sağlamalı temiz kopya, gerçek saldırının yerine geçiyordu."""
    cases = [
        [_segment(0, CLEAN[:8]), _segment(8, CLEAN[8:], bad=True), _segment(8, ATTACK[8:])],
        [_segment(0, CLEAN, bad=True), _segment(0, ATTACK)],
        [_segment(0, ATTACK), _segment(0, CLEAN, bad=True)],
    ]
    for case in cases:
        packets, notes = _parse(tmp_path, [_syn(), *case])
        assert _targets(packets) == [read_http(ATTACK).target]
        assert len(notes) == 1 and "farklı içerikle" in notes[0]
    # Tersi: saldırı alıcının atacağı pakette ise masum istemci suçlanmaz.
    packets, _ = _parse(tmp_path, [_syn(), _segment(0, ATTACK, bad=True), _segment(0, CLEAN)])
    assert _targets(packets) == [read_http(CLEAN).target]


def test_checksum_offload_capture_is_read_in_full(tmp_path):
    """Sağlamayı ağ kartına bırakan makinede giden HER paket hatalı görünür; hiçbiri elenmez."""
    half = len(ATTACK) // 2
    packets, notes = _parse(tmp_path, [
        _syn(bad=True), _segment(half, ATTACK[half:], bad=True), _segment(0, ATTACK[:half], bad=True),
        _segment(0, ATTACK[:half], bad=True), _segment(len(ATTACK) - 1, b"\0", bad=True),
    ])
    assert _targets(packets) == [read_http(ATTACK).target]
    assert notes == []


def test_checksum_matches_scapy():
    for size in (0, 1, 2, 777):
        for network in (IP(src=CLIENT, dst=SERVER), IPv6(src="fe80::1", dst="2001:db8::9")):
            packet = network.__class__(bytes(network / TCP(seq=size) / random.Random(size).randbytes(size)))
            segment = bytes(packet[TCP])
            assert has_valid_checksum(packet.src, packet.dst, segment)
            assert not has_valid_checksum(packet.src, packet.dst, segment[:4] + b"\xab" + segment[5:])


# --- Bölünmüş SMB, Kerberos, Stratum: H5 ---


def _smb_create(name, message_id=1):
    path = name.encode("utf-16-le")
    header = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16x", 64, 0, 0, 5, 0, 0, 0, message_id, 0, 0, 0)
    body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 2, 0, 0, 1, 0, 120, len(path), 0, 0) + path
    return (len(header + body)).to_bytes(4) + header + body


def _smb_write(size):
    header = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16x", 64, 0, 0, 9, 0, 0, 0, 2, 0, 0, 0)
    return (len(header) + size).to_bytes(4) + header + b"x" * size


def _paths(packets):
    return [command.path for p in packets if p.app is not None for command in p.app.commands]


@pytest.mark.parametrize("order", [1, -1], ids=["sıralı", "ters"])
def test_split_smb_request_is_joined(tmp_path, order):
    data = _smb_create("belge.docx.kilit")
    for cut in (1, 4, 6, 30, 70, len(data) - 2):
        pieces = [_segment(0, data[:cut], dport=445), _segment(cut, data[cut:], dport=445)][::order]
        packets, _ = _parse(tmp_path, [_syn(dport=445), *pieces])
        assert _paths(packets) == ["belge.docx.kilit"], cut


def test_request_after_the_tail_of_a_large_write_is_read(tmp_path):
    data = _smb_write(5000) + _smb_create("sonraki.txt")
    pieces = [_segment(at, data[at:at + 1400], dport=445) for at in range(0, len(data), 1400)]
    packets, _ = _parse(tmp_path, [_syn(dport=445), *pieces])
    assert _paths(packets) == ["sonraki.txt"]


def test_file_content_that_looks_like_smb_is_not_a_command(tmp_path):
    """Paylaşıma kopyalanan bir kayıt dosyasının içi, o makinenin komutu sanılmamalı."""
    write = _smb_write(3000)
    inner = _smb_create("icerik.kilit")
    data = write[:1400] + inner + write[1400 + len(inner):]
    packets, _ = _parse(tmp_path, [
        _syn(dport=445), _segment(0, data[:1400], dport=445), _segment(1400, data[1400:], dport=445),
    ])
    assert _paths(packets) == []


def test_split_mining_call_is_joined(tmp_path):
    line = b'{"id":1,"method":"mining.subscribe","params":["x"]}\n'
    packets, _ = _parse(tmp_path, [_segment(0, line[:14], dport=3333), _segment(14, line[14:], dport=3333)])
    assert [p.app and p.app.method for p in packets] == ["mining.subscribe", None]
    packets, _ = _parse(tmp_path, [_segment(0, b'{"a":1,', dport=3333), _segment(7, b'"method":"x"}\n', dport=3333)])
    assert [p.app for p in packets] == [None, None]


def test_state_is_bounded_and_random_segments_never_raise():
    reader, noise = AppReader(), random.Random(3)
    starts = [b"GET /", b"{", b"\0\0\x01\0\xfeSMB", b"\0\0\0\x40\x6a", b"HTTP/1.1 200 OK\r\n", b"\r\n", b"\x16\x03",
              b""]
    for i in range(60_000):
        port = noise.choice([80, 88, 445, 3333])
        ends = ("10.0.0.1", noise.randrange(30_000), "10.0.0.2", port)
        reader.messages.position = i
        if noise.random() < 0.3:
            reader.begin(*ends, noise.randrange(2**32))
        payload = noise.choice(starts) + noise.randbytes(noise.randrange(40))
        reader.read_tcp(*ends, noise.randrange(3000), payload or b"x", lambda: noise.random() < 0.5)
    messages = reader.messages
    assert len(messages._open) <= 4096 and len(messages._streams) <= 16_384
    assert all(len(s.opened.buffer) <= MAX_BUFFER for s in messages._streams.values() if s.opened)
    list(messages.settle(lambda _position: None))
    assert not messages._open


# --- IP parçaları: H1 ---


def _fragmented_scan(size):
    return [
        part for port in range(1, 60)
        for part in fragment(IP(src=CLIENT, dst=SERVER, id=port) / TCP(sport=50000, dport=port, flags="S"), size)
    ]


@pytest.mark.parametrize("order", [1, -1], ids=["sıralı", "ters"])
def test_fragmented_scan_is_seen(tmp_path, order):
    """H1: `nmap -f` TEMİZ çıkıyordu ve raporda hiçbir not yoktu."""
    packets, notes = _parse(tmp_path, [ETHER / part for part in _fragmented_scan(8)[::order]])
    assert len(packets) == 59 * 3
    assert _rules(packets, "SEC-PORT-SCAN-001")
    assert notes == []


def test_fragmented_request_is_read_over_ipv4_and_ipv6(tmp_path):
    tcp = TCP(sport=40000, dport=80, flags="PA", seq=1) / ATTACK
    parts6 = fragment6(IPv6(src="fd00::1", dst="fd00::2") / IPv6ExtHdrFragment(id=7) / tcp, 72)
    for parts in (fragment(IP(src=CLIENT, dst=SERVER) / tcp, 24), parts6):
        assert len(parts) > 2
        packets, notes = _parse(tmp_path, [ETHER / part for part in parts])
        assert _targets(packets) == [read_http(ATTACK).target]
        # Paket sayısı ve boyları değişmez; kayıtta gerçekten bu parçalar vardır.
        assert [p.length for p in packets] == [len(ETHER / part) for part in parts]
        assert notes == []


def test_conflicting_fragments_are_reported_not_guessed(tmp_path):
    packet = IP(src=CLIENT, dst=SERVER, id=9) / UDP(sport=1, dport=2) / Raw(b"A" * 64)
    first, *rest = fragment(packet, 24)
    forged = first.copy()
    forged[Raw].load = first[Raw].load[:-1] + b"Z"
    _, notes = _parse(tmp_path, [ETHER / part for part in (first, forged, *rest)])
    assert len(notes) == 1 and "IP parçası" in notes[0]
    # İki kez yakalanan aynı parça çelişki değildir.
    _, notes = _parse(tmp_path, [ETHER / part for part in (first, first, *rest)])
    assert notes == []


def test_few_incomplete_datagrams_are_ordinary_but_many_are_reported(tmp_path):
    plain = [ETHER / IP(src=CLIENT, dst=SERVER) / UDP(sport=1, dport=2) for _ in range(200)]
    lone = [ETHER / part for part in _fragmented_scan(8)[::3]]
    assert _parse(tmp_path, plain + lone[:1])[1] == []
    assert "kalanı kayıtta olmayan" in _parse(tmp_path, plain + lone)[1][0]


def test_fragment_memory_is_bounded_and_evictions_are_counted():
    assembler = FragmentAssembler()
    for i in range(3000):
        assert assembler.feed(i, 0, bytes(60_000), True, i, 0.0) is None
        assert assembler._held <= 16 * 1024 * 1024 and len(assembler._datagrams) <= 1024
    assert assembler.rejected > 2000
    # Kimlik numarası sonradan yeniden kullanılınca eski parçayla birleşmez.
    assembler = FragmentAssembler()
    assembler.feed("a", 0, b"A" * 8, True, 0, 0.0)
    assert assembler.feed("a", 8, b"B" * 8, False, 1, 100.0) is None
    assert assembler.feed("a", 0, b"C" * 8, True, 2, 101.0) == (2, b"C" * 8 + b"B" * 8)


# --- Sarmallar ve notlar: H18, H25 ---

INNER = bytes(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1, dport=445))


@pytest.mark.parametrize(("name", "outer"), [
    ("MPLS", Ether(type=0x8847) / Raw(b"\x00\x01\x01\x40" + INNER)),
    ("ESP", ETHER / IP(proto=50) / Raw(b"\x12\x34\x56\x78" + bytes(60))),
    ("GRE", ETHER / IP(proto=47) / Raw(b"\x10\x00\x88\xbe" + bytes(60))),
    ("GENEVE", ETHER / IP() / UDP(sport=50000, dport=6081) / Raw(b"\x00\x00\x65\x58\x00\x00\x01\x00" + INNER)),
    ("GTP-U", ETHER / IP() / UDP(sport=2152, dport=2152) / Raw(b"\x30\xff\x00\x28\x00\x00\x00\x01" + INNER)),
    ("Teredo", ETHER / IP() / UDP(sport=50000, dport=3544) / Raw(bytes(IPv6() / TCP()))),
    ("ESP (UDP)", ETHER / IP() / UDP(sport=4500, dport=4500) / Raw(b"\x12\x34\x56\x78" + bytes(60))),
])
def test_uninspected_tunnel_is_named_in_a_note(tmp_path, name, outer):
    _, notes = _parse(tmp_path, [outer])
    assert len(notes) == 1 and f"({name})" in notes[0] and "incelenmedi" in notes[0]


@pytest.mark.parametrize("payload", [
    IP() / UDP(sport=6081, dport=53000) / Raw(b"siradan veri".ljust(40)),
    IP() / UDP(sport=2152, dport=443) / Raw(b"\x40" + bytes(40)),
    IP() / UDP(sport=4500, dport=4500) / Raw(bytes(4) + b"IKE pazarligi".ljust(40)),
    IP() / UDP(sport=4500, dport=4500) / Raw(b"\xff"),
], ids=["6081 istemci portu", "2152 istemci portu", "IKE", "NAT keep-alive"])
def test_ordinary_udp_on_a_tunnel_port_leaves_no_note(tmp_path, payload):
    assert _parse(tmp_path, [ETHER / payload])[1] == []


def test_old_double_tagging_is_read(tmp_path):
    frame = Ether(type=0x9100) / Raw(bytes(Dot1Q(vlan=5))[:2] + b"\x08\x00" + INNER)
    packets, notes = _parse(tmp_path, [frame])
    assert (packets[0].src_ip, packets[0].dst_port, notes) == ("10.0.0.1", 445, [])


def test_header_behind_an_unread_extension_is_reported(tmp_path):
    """AH ile korunan TCP okunabilir durumdadır ama ayrıştırılmaz; not olmadan TEMİZ çıkıyordu."""
    shield = bytes([6, 4, 0, 0]) + bytes(20)
    _, notes = _parse(tmp_path, [ETHER / IP(proto=51) / Raw(shield + INNER[20:])])
    assert len(notes) == 1


def test_clipped_leftover_frame_does_not_mark_the_report_incomplete(tmp_path):
    """H25: 440 bin pakette tek bir 4 baytlık artık, raporu "analiz eksik" yapıyordu."""
    path = tmp_path / "a.pcap"
    wrpcap(str(path), [ETHER / IP(src=CLIENT, dst=SERVER) / UDP(sport=1, dport=2)] * 50)
    path.write_bytes(path.read_bytes() + struct.pack("<IIII", int(T0), 0, 4, 60) + bytes(4))
    parser = PCAPParser(path)
    assert len(parser.parse()) == 51
    assert parser.capture_notes == []


# --- Bilerek konan hataların bulduğu boşluklar ---


def test_repeated_syn_does_not_cut_a_request_in_half(tmp_path):
    # Kalan parçalar ters sırada: yeni bir bağlantı sanılırsa isteğin sonu kaybolur.
    packets, notes = _parse(tmp_path, [
        _syn(), _segment(0, ATTACK[:20]), _syn(), _segment(40, ATTACK[40:]), _segment(20, ATTACK[20:40]),
    ])
    assert _targets(packets) == [read_http(ATTACK).target] and notes == []


def test_one_byte_probe_is_not_a_conflict(tmp_path):
    """Bağlantıyı açık tutan sonda son baytı rastgele bir değerle yineler; delil notu gerektirmez."""
    half = len(ATTACK) // 2
    parts = [_syn(), _segment(0, ATTACK[:half]), _segment(half - 1, b"\0"), _segment(half, ATTACK[half:])]
    packets, notes = _parse(tmp_path, parts)
    assert _targets(packets) == [read_http(ATTACK).target] and notes == []
    parts[2] = _segment(half - 2, b"\0\0")
    assert len(_parse(tmp_path, parts)[1]) == 1


def test_first_copy_is_kept_when_neither_checksum_is_valid(tmp_path):
    """Sağlamayı ağ kartına bırakan makinede iki kopya da hatalı görünür; seçim yapılamaz."""
    half = len(ATTACK) // 2
    packets, notes = _parse(tmp_path, [
        _syn(), _segment(0, ATTACK[:half], bad=True), _segment(0, b"X" * half, bad=True),
        _segment(half, ATTACK[half:], bad=True),
    ])
    assert _targets(packets) == [read_http(ATTACK).target] and len(notes) == 1


def test_joined_snmp_is_not_dissected_again(tmp_path, monkeypatch):
    """161. porta giden parçalı çöp selinin her parçası Scapy'de ASN.1 olarak çözülüyor, kayıt dakikalar sürüyordu."""
    dissected = []
    monkeypatch.setattr("modules.parser.dissect", lambda *a: dissected.append(a) or dissect(*a))
    datagram = UDP(sport=40000, dport=161) / Raw(b"\x0b" * 100)
    parts = [ETHER / part for part in fragment(IP(src=CLIENT, dst=SERVER, id=9) / datagram, 48)]
    _parse(tmp_path, parts)
    assert len(parts) == 3 and not dissected


@pytest.mark.parametrize("version", [4, 6])
def test_fragmented_snmp_and_mdns_are_read_from_the_whole(tmp_path, version):
    """Kısayol SNMP içeriğini kaybetmemeli; mDNS'in DNS alanları ise yalnız bütünden okunur."""
    snmp = SNMP(community="public", PDU=SNMPnext(varbindlist=[SNMPvarbind(oid=ASN1_OID("1.3.6.1.2.1"))] * 8))
    mdns = DNS(id=7, qr=1, aa=1, an=[DNSRR(rrname=f"yazici{i}.local", rdata="192.168.1.9") for i in range(8)])
    parts = []
    for number, (port, message) in enumerate(((161, snmp), (5353, mdns)), 1):
        datagram = UDP(sport=port, dport=port) / Raw(bytes(message))
        if version == 4:
            parts += fragment(IP(src=CLIENT, dst=SERVER, id=number) / datagram, 16)
        else:
            parts += fragment6(IPv6(src="fd00::1", dst="fd00::2") / IPv6ExtHdrFragment(id=number) / datagram, 72)
    packets, _ = _parse(tmp_path, [ETHER / part for part in parts])
    assert [(p.app.operation, p.app.is_default_community) for p in packets if isinstance(p.app, SnmpMessage)] == [
        ("GETNEXT", True)
    ]
    assert [len(p.dns_answers) for p in packets if p.dns_answers] == [8]


def test_fragmented_tcp_on_the_snmp_port_is_still_tcp(tmp_path):
    """SNMP kısayolu yalnız UDP içindir: 161. porttaki bölünmüş web isteği okunmalı."""
    request = IP(src=CLIENT, dst=SERVER, id=3) / TCP(sport=40000, dport=161, flags="PA", seq=1) / ATTACK
    packets, _ = _parse(tmp_path, [ETHER / part for part in fragment(request, 40)])
    assert _targets(packets) == [read_http(ATTACK).target]


def test_fragments_that_do_not_fit_are_rejected():
    def rejected(*parts):
        assembler = FragmentAssembler()
        results = [assembler.feed("a", *part, position, T0) for position, part in enumerate(parts)]
        assembler.finish()
        assert not any(results)
        return assembler.rejected, assembler.incomplete
    assert rejected((0, b"A" * 16, True), (8, b"B" * 16, False)) == (2, 0)  # farklı içerikle örtüşme
    assert rejected((0, b"A" * 9, True), (16, b"B" * 8, False)) == (2, 0)  # son olmayan parça 8'in katı değil
    assert rejected((0, b"A" * 8, True), (16, b"B" * 8, False)) == (0, 2)  # yalnız eksik


def test_number_of_open_datagrams_is_bounded():
    assembler = FragmentAssembler()
    for i in range(1025):
        assembler.feed(i, 0, b"A" * 8, True, i, T0)
    assert assembler.rejected == 1
    assembler.finish()
    assert (assembler.rejected, assembler.incomplete) == (1, 1024)
