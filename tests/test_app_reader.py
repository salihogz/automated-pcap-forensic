"""Ayrıştırıcının uygulama bilgisini iki yolda da (hızlı ve Scapy) paketlere yazması."""
import struct
from unittest.mock import patch

import pytest
from scapy.all import (
    ARP,
    BOOTP,
    DHCP,
    DNS,
    DNSQR,
    DNSRR,
    IP,
    TCP,
    UDP,
    Ether,
    ICMPv6ND_RA,
    ICMPv6NDOptPrefixInfo,
    IPv6,
    Raw,
    wrpcap,
)

from modules.app_layer.arp import ArpMessage
from modules.app_layer.dhcp import DhcpMessage
from modules.app_layer.dns_header import DnsHeader
from modules.app_layer.http import HttpMessage
from modules.app_layer.reader import AppReader, TlsHandshake
from modules.app_layer.router_advert import RouterAdvert
from modules.app_layer.stratum import StratumMessage
from modules.fast_headers import HeaderReader
from modules.parser import PCAPParser

GET = b"GET /a?id=1 HTTP/1.1\r\nHost: a.example\r\n\r\n"
# SNMP v1 GET, topluluk adı "public"
SNMP_GET = b"\x30\x18\x02\x01\x00\x04\x06public\xa0\x0b\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x00"
ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def _client_hello() -> bytes:
    name = b"a.example"
    server_name = b"\x00\x00" + (len(name) + 5).to_bytes(2) + (len(name) + 3).to_bytes(2) + b"\x00"
    extensions = server_name + len(name).to_bytes(2) + name
    body = b"\x03\x03" + b"r" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    body += len(extensions).to_bytes(2) + extensions
    message = b"\x01" + len(body).to_bytes(3) + body
    return b"\x16\x03\x01" + len(message).to_bytes(2) + message


@pytest.fixture(params=["hızlı", "scapy"])
def parse(request, tmp_path):
    def run(*packets):
        path = tmp_path / "a.pcap"
        wrpcap(str(path), list(packets))
        if request.param == "hızlı":
            return PCAPParser(path).parse()
        with patch.object(HeaderReader, "read", return_value=None):
            return PCAPParser(path).parse()
    return run


def test_http_is_read_on_any_port_and_ignores_ethernet_padding(parse):
    tcp = TCP(sport=40000, dport=8081, options=[("NOP", None)] * 4)
    packet, bare = parse(ETHER / IP() / tcp / GET / Raw(b""), ETHER / IP() / tcp)
    assert isinstance(packet.app, HttpMessage)
    assert (packet.app.target, packet.app.host) == ("/a?id=1", "a.example")
    assert bare.app is None


def test_ethernet_padding_is_not_payload(parse):
    segment = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=80)
    frame = Ether(bytes(ETHER / segment) + b"HTTP/1.1 200 OK\r\n\r\n")
    assert parse(frame)[0].app is None


def test_client_hello_split_over_two_segments_lands_on_the_completing_packet(parse):
    hello = _client_hello()
    ip = IP(src="10.0.0.1", dst="203.0.113.9")
    first = ETHER / ip / TCP(sport=40000, dport=443, seq=1000) / hello[:30]
    second = ETHER / ip / TCP(sport=40000, dport=443, seq=1030) / hello[30:]
    stranger = ETHER / ip / TCP(sport=40001, dport=443, seq=1030) / hello[30:]
    packets = parse(first, stranger, second)
    assert [packet.app is None for packet in packets] == [True, True, False]
    assert isinstance(packets[2].app, TlsHandshake)
    assert packets[2].app.client_hello.sni == "a.example"


def test_second_handshake_on_the_same_endpoints_is_read(parse):
    """Kaynak port yeniden kullanıldığında ikinci bağlantının SNI'ı da kanıttır."""
    hello = _client_hello()
    ip = IP(src="10.0.0.1", dst="203.0.113.9")
    first = ETHER / ip / TCP(sport=40000, dport=443, seq=1000) / hello
    second = ETHER / ip / TCP(sport=40000, dport=443, seq=900_000) / hello.replace(b"a.example", b"b.example")
    assert [packet.app.client_hello.sni for packet in parse(first, second)] == ["a.example", "b.example"]


def test_stratum_is_read_after_the_handshake_search_ended(parse):
    """Madencilik dakikalar süren bağlantıdır; ilk paketlerden sonrası da okunmalı."""
    ip = IP(src="10.0.0.1", dst="203.0.113.9")
    line = b'{"id":4,"method":"mining.submit","params":["cuzdan","x"]}\n'
    noise = [ETHER / ip / TCP(sport=40000, dport=3333, seq=1 + i) / b"." for i in range(8)]
    *_, last = parse(*noise, ETHER / ip / TCP(sport=40000, dport=3333, seq=100) / line)
    assert last.app == StratumMessage("mining.submit", True)


def test_directory_and_management_protocols_are_read(parse):
    """SMB, Kerberos ve SNMP mesajı el sıkışma araması bitmiş bağlantıda da, iki yoldan da okunur."""
    ip = IP(src="10.0.0.1", dst="10.0.0.2")
    smb = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16x", 64, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0)
    noise = [ETHER / ip / TCP(sport=40000, dport=445, seq=1 + i) / b"." for i in range(8)]
    *_, smb_packet, snmp_packet = parse(
        *noise, ETHER / ip / TCP(sport=40000, dport=445, seq=100) / (len(smb).to_bytes(4) + smb),
        ETHER / ip / UDP(sport=40000, dport=161) / SNMP_GET,
    )
    assert [command.name for command in smb_packet.app.commands] == ["SESSION_SETUP"]
    assert (snmp_packet.app.operation, snmp_packet.app.is_default_community) == ("GET", True)


@pytest.mark.parametrize(("transport", "port", "first_byte", "wanted"), [
    ("TCP", 445, 0, True), ("TCP", 139, 0, True), ("TCP", 88, 0, True), ("TCP", 443, 0, False),
    ("TCP", 445, 0x17, False), ("UDP", 161, 0x30, True), ("UDP", 88, 0x6A, True), ("UDP", 162, 0x30, False),
])
def test_known_ports_are_wanted_after_the_handshake_search_ended(transport, port, first_byte, wanted):
    """Scapy bu portları tanıdığı için bugün hızlı yola girmezler; eleme yine de onları atmamalı."""
    reader = AppReader()
    reader._finished = {("10.0.0.1", 40000, "10.0.0.2", port)}
    assert reader.wants(transport, "10.0.0.1", 40000, "10.0.0.2", port, first_byte) is wanted


def test_local_protocols(parse):
    dns = DNS(id=7, qr=1, qd=DNSQR(qname="wpad"), an=DNSRR(rrname="wpad", rdata="10.0.0.66"))
    dhcp = BOOTP(op=2, chaddr=b"\x02" * 6) / DHCP(options=[("message-type", "offer"), ("router", "10.0.0.66"), "end"])
    llmnr, offer, arp, advert = parse(
        ETHER / IP() / UDP(sport=5355, dport=50000) / Raw(bytes(dns)),
        ETHER / IP() / UDP(sport=67, dport=68) / dhcp,
        ETHER / ARP(op=2, psrc="10.0.0.1", hwsrc="02:00:00:00:00:66", pdst="10.0.0.5"),
        ETHER / IPv6(src="fe80::1", dst="ff02::1") / ICMPv6ND_RA() / ICMPv6NDOptPrefixInfo(prefix="2001:db8::"),
    )
    assert isinstance(llmnr.app, DnsHeader)
    assert llmnr.app.answer_ips == ("10.0.0.66",)
    assert isinstance(offer.app, DhcpMessage)
    assert (offer.app.message_type, offer.app.router) == ("OFFER", "10.0.0.66")
    assert isinstance(arp.app, ArpMessage)
    assert (arp.app.sender_mac, arp.app.is_reply) == ("02:00:00:00:00:66", True)
    assert isinstance(advert.app, RouterAdvert)
    assert advert.app.prefixes == ("2001:db8::/64",)


def test_dns_rcode_and_transaction_id(parse):
    dns = DNS(id=4660, qr=1, rcode=3, qd=DNSQR(qname="yok.example"))
    answer, plain = parse(ETHER / IP() / UDP(sport=53, dport=50000) / dns, ETHER / IP() / UDP(sport=1, dport=2))
    assert (answer.dns_rcode, answer.dns_transaction_id) == (3, 4660)
    assert answer.app is None
    assert (plain.dns_rcode, plain.dns_transaction_id) == (None, None)


def test_reader_failure_keeps_the_packet(parse):
    with patch.object(AppReader, "read_tcp", side_effect=IndexError("simüle")):
        packet = parse(ETHER / IP() / TCP(sport=40000, dport=80) / GET)[0]
    assert (packet.dst_port, packet.app) == (80, None)


def test_arp_reader_failure_keeps_the_packet(parse):
    with patch.object(AppReader, "read_arp", side_effect=IndexError("simüle")):
        packet = parse(ETHER / ARP(psrc="10.0.0.1", pdst="10.0.0.5"))[0]
    assert (packet.src_ip, packet.app) == ("10.0.0.1", None)
