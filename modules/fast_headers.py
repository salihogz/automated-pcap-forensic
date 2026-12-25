# modules/fast_headers.py
"""
Automated PCAP Forensic Analysis Tool - Hızlı başlık okuma.

Scapy her paketi en içteki katmana kadar çözer. Gerçek bir capture'da
paketlerin %98'i TCP/443'tü ve sürenin büyük bölümü, raporda yalnızca "TLS" diye
geçen şifreli içeriğin çözülmesine gidiyordu. Burada sıradan TCP/UDP paketlerinin
ve ping mesajlarının başlığı doğrudan bayttan okunur; 53. ve 5353. porttaki yükü
`fast_dns` çözer.

DEĞİŞMEZ KURAL: `HeaderReader.read` ya Scapy yoluyla BİREBİR aynı sonucu verir ya
da None döndürüp paketi Scapy'ye bırakır. Emin olunmayan hiçbir durumda tahmin
yapılmaz; burada kaçan bir istisna adli kanıtı sessizce değiştirirdi.
`tests/test_fast_headers.py` iki yolu bozuk paketlerde karşılaştırır.
"""
import struct
import sys
from functools import lru_cache
from socket import AF_INET, AF_INET6, inet_ntop
from typing import NamedTuple

from scapy.all import TCP, UDP

import config
from modules.fast_dns import DnsFields, read_dns, read_moved_dns

_ETHERNET_HEADER = 14
_VLAN_TAG = 4
# 802.1Q, 802.1ad ve eski QinQ türü 0x9100; son ikisi sağlayıcı ağlarında dış etikettir.
_VLAN_TYPES = frozenset({b"\x81\x00", b"\x88\xa8", b"\x91\x00"})
_MAX_VLAN_TAGS = 2
_DNS_PORT, _MDNS_PORT = 53, 5353
# Scapy bundan kısa bir TCP/DNS mesajını reddeder.
_MIN_TCP_DNS_LENGTH = 14
_IPV4_HEADER = 20
_IPV6_HEADER = 40
_TCP_HEADER = 20
_UDP_HEADER = 8
_ICMP_HEADER = 8
# Yalnız echo isteği/yanıtı: diğer tiplerin başlık uzunluğu tipe göre değişir.
_ICMP_ECHO_TYPES = frozenset({0, 8})
_ICMP_NUMBER, _TCP_NUMBER, _UDP_NUMBER = 1, 6, 17
# TCP-AO seçeneği bozuksa Scapy TCP katmanının tamamını düşürür.
_TCP_OPTION_AO = 29
# Hemen her TCP paketindeki dizilim: NOP, NOP, Timestamp. Zaman damgasının
# baytları arasında tesadüfen 29 geçebilir; tanınmazsa paketlerin ~%2'si boşuna
# Scapy'ye giderdi.
_TIMESTAMP_ONLY = b"\x01\x01\x08\x0a"
_TIMESTAMP_ONLY_LENGTH = 12

# Scapy bu portlarda içeriği de çözer, ama sonuç etiketi değiştirmez: içerik ne
# olursa olsun 443 "TLS", 80/8080 "HTTP" çıkar. Karşı port da Scapy'nin tanıdığı
# bir portsa hangi katmanın seçileceği belirsizdir ve paket Scapy'ye bırakılır.
# SMB ve RPC (135, 139, 445) içeriği de etiketi değiştirmez, ama çözmesi pahalıdır.
_CONTENT_INDEPENDENT_TCP_PORTS = frozenset({80, 135, 139, 443, 445, 8080})
# UDP'de aynı durumdakiler ve içerik ne olursa olsun çıkan etiket. 161. porta giden 1500 baytlık çöp,
# ASN.1 diye çözüldüğü için sıradan bir paketin 20 katı sürüyordu.
_CONTENT_INDEPENDENT_UDP_PORTS = {
    67: "DHCP", 68: "DHCP", 123: "NTP", 137: None, 138: None, 161: "SNMP", 162: "SNMP",
}

_IPV4_FIELDS = struct.Struct("!H2xHxB")  # toplam uzunluk, parçalanma, protokol
_PORTS = struct.Struct("!HH")


class HeaderFields(NamedTuple):
    """Başlıktan okunan, Scapy yolundakiyle aynı anlamdaki alanlar."""

    src_ip: str
    dst_ip: str
    is_ipv6: bool
    transport_protocol: str
    application_protocol: str | None
    src_port: int | None
    dst_port: int | None
    tcp_flags: str | None
    dns: DnsFields | None = None
    icmp_type: int | None = None
    # Taşıma yükünün pakette başladığı ve bittiği yer; dolgu baytları dışarıda kalır.
    payload_start: int = 0
    payload_end: int = 0
    transport_start: int = 0


@lru_cache(maxsize=65536)
def _address(packed: bytes) -> str:
    """Adresi metne çevirir; aynı adres için hep aynı (intern edilmiş) nesne döner."""
    return sys.intern(inet_ntop(AF_INET if len(packed) == 4 else AF_INET6, packed))


@lru_cache(maxsize=512)
def _flag_text(bits: int) -> str:
    """9 bitlik TCP bayrak alanını Scapy'nin harf sırasıyla yazar."""
    letters = "".join(letter for i, letter in enumerate("FSRPAUECN") if bits >> i & 1)
    return sys.intern(letters or config.DEFAULT_FLAGS)


def _dissected_ports(layer: type) -> frozenset[int] | None:
    """Scapy'nin içeriğini çözdüğü portlar; porttan bağımsız bir kural varsa None.

    Liste Scapy'nin kendi tablosundan okunur: yeni bir sürüm başka bir portu
    tanımaya başlarsa o port kendiliğinden Scapy yoluna geçer.
    """
    ports: set[int] = set()
    for conditions, _layer in layer.payload_guess:
        matched = {conditions[name] for name in ("sport", "dport") if name in conditions}
        if not matched:
            return None
        ports |= matched
    return frozenset(ports)


class Fragment(NamedTuple):
    """Bir IPv4 parçasının birleştirme için gereken alanları."""

    fields: HeaderFields
    protocol: int
    identity: int
    offset: int
    more: bool
    data: bytes


# Bağlantı türü -> (IP türünün yeri, başlığın uzunluğu): `tcpdump -i any`nin iki biçimi.
_COOKED_LAYOUTS = {113: (14, 16), 276: (0, 20)}
_RAW_IP_LINKTYPES = frozenset({12, 101, 228, 229})
_IP_TYPES = {4: b"\x08\x00", 6: b"\x86\xdd"}


def as_ethernet(raw: bytes, linktype: int) -> bytes | None:
    """IP taşıyan kaydı Ethernet çerçevesi biçimine getirir; biçim tanınmıyorsa None."""
    if linktype in _COOKED_LAYOUTS:
        at, header = _COOKED_LAYOUTS[linktype]
        ether_type = raw[at : at + 2]
        return bytes(12) + ether_type + raw[header:] if ether_type in _IP_TYPES.values() else None
    if linktype in _RAW_IP_LINKTYPES and raw and (ether_type := _IP_TYPES.get(raw[0] >> 4)):
        return bytes(12) + ether_type + raw
    return None


class HeaderReader:
    """Ethernet çerçevelerinden TCP/UDP başlığı okur.

    Port tabloları nesne kurulurken okunur; o sırada bütün Scapy katmanları
    (TLS, HTTP) yüklenmiş olur.
    """

    def __init__(self) -> None:
        self._tcp_ports = _dissected_ports(TCP)
        self._udp_ports = _dissected_ports(UDP)

    def read(self, frame: bytes) -> HeaderFields | None:
        """Başlık alanlarını döndürür; paket sıradan değilse None (Scapy çözmeli)."""
        ether_type = frame[12:14]
        network = _ETHERNET_HEADER
        while ether_type in _VLAN_TYPES:
            ether_type = frame[network + 2 : network + 4]
            network += _VLAN_TAG
            if network > _ETHERNET_HEADER + _MAX_VLAN_TAGS * _VLAN_TAG:
                return None
        if ether_type == b"\x08\x00":
            transport = network + _IPV4_HEADER
            # 0x45: sürüm 4, seçeneksiz başlık.
            if len(frame) < transport or frame[network] != 0x45:
                return None
            total_length, fragment, protocol = _IPV4_FIELDS.unpack_from(frame, network + 2)
            # 0x3FFF: "devamı var" biti ve parça konumu; DF biti önemsizdir.
            if fragment & 0x3FFF:
                return None
            available = total_length - _IPV4_HEADER
            source, destination = frame[network + 12 : network + 16], frame[network + 16 : transport]
            is_ipv6 = False
        elif ether_type == b"\x86\xdd":
            transport = network + _IPV6_HEADER
            if len(frame) < transport or frame[network] >> 4 != 6:
                return None
            available = _PORTS.unpack_from(frame, network + 4)[0]
            protocol = frame[network + 6]
            source, destination = frame[network + 8 : network + 24], frame[network + 24 : transport]
            is_ipv6 = True
        else:
            return None

        # Başlık hem yakalanmış hem de IP uzunluk alanının içinde olmalı; Scapy
        # uzunluğun dışında kalan baytları dolgu sayar ve taşıma katmanını görmez.
        available = min(available, len(frame) - transport)
        flags: str | None = None
        if protocol == _TCP_NUMBER:
            if available < _TCP_HEADER:
                return None
            header_length = (frame[transport + 12] >> 4) * 4
            if header_length < _TCP_HEADER or available < header_length:
                return None
            options = frame[transport + _TCP_HEADER : transport + header_length]
            if _TCP_OPTION_AO in options and not (
                len(options) == _TIMESTAMP_ONLY_LENGTH and options.startswith(_TIMESTAMP_ONLY)
            ):
                return None
            flags = _flag_text((frame[transport + 12] & 1) << 8 | frame[transport + 13])
            name, dissected, harmless = "TCP", self._tcp_ports, _CONTENT_INDEPENDENT_TCP_PORTS
        elif protocol == _UDP_NUMBER:
            if available < _UDP_HEADER:
                return None
            name, dissected, harmless = "UDP", self._udp_ports, _CONTENT_INDEPENDENT_UDP_PORTS
        elif protocol == _ICMP_NUMBER and not is_ipv6:
            if available < _ICMP_HEADER or frame[transport] not in _ICMP_ECHO_TYPES:
                return None
            return HeaderFields(
                _address(source), _address(destination), False, "ICMP", None, None, None, None,
                icmp_type=frame[transport],
            )
        else:
            return None

        src_port, dst_port = _PORTS.unpack_from(frame, transport)
        if dissected is None:
            return None
        dns: DnsFields | None = None
        application = application_from_ports(src_port, dst_port, name)
        is_mdns = protocol == _UDP_NUMBER and (src_port == _MDNS_PORT or dst_port == _MDNS_PORT)
        if src_port == _DNS_PORT or dst_port == _DNS_PORT or is_mdns:
            dns_port = _MDNS_PORT if is_mdns else _DNS_PORT
            other = dst_port if src_port == dns_port else src_port
            if other in dissected and other != dns_port:
                return None
            # Uzunluk alanı yakalanan yükle uyuşmuyorsa (kırpılmış, bozuk ya da
            # birden çok TCP parçasına bölünmüş mesaj) nerede bittiği belirsizdir.
            if protocol == _UDP_NUMBER:
                start = transport + _UDP_HEADER
                complete = frame[transport + 4] << 8 | frame[transport + 5] == available
            else:
                start = transport + header_length + 2
                size = available - header_length - 2
                complete = size >= _MIN_TCP_DNS_LENGTH and frame[start - 2] << 8 | frame[start - 1] == size
            # Yüksüz TCP paketi (SYN, ACK) DNS mesajı taşımaz, yalnız portu DNS'tir.
            if protocol == _UDP_NUMBER or available > header_length:
                dns = read_dns(frame[start : transport + available]) if complete else None
                if dns is None:
                    return None
                application = "DNS"
        elif src_port in dissected or dst_port in dissected:
            if protocol == _UDP_NUMBER:
                for port in (src_port, dst_port):
                    # İki portun etiketi farklıysa sonucu Scapy'nin seçtiği katman belirler.
                    if port in dissected and (port not in harmless or harmless[port] != application):
                        return None
            elif src_port in dissected:
                if src_port not in harmless or dst_port in dissected:
                    return None
            elif dst_port not in harmless:
                return None
        if application is None and protocol == _UDP_NUMBER:
            start = transport + _UDP_HEADER
            if frame[transport + 4] << 8 | frame[transport + 5] == available and (
                dns := read_moved_dns(src_port, dst_port, frame[start : transport + available])
            ):
                application = "DNS"

        # Her pakette çalışır; `HeaderFields(...)` çağrısı iki katı sürer (bkz. models.build_packet).
        return tuple.__new__(HeaderFields, (
            _address(source),
            _address(destination),
            is_ipv6,
            name,
            application,
            src_port,
            dst_port,
            flags,
            dns,
            None,
            transport + (header_length if protocol == _TCP_NUMBER else _UDP_HEADER),
            transport + available,
            transport,
        ))

    def read_fragment(self, frame: bytes) -> Fragment | None:
        """Seçeneksiz IPv4 başlıklı TCP/UDP/ICMP parçasını okur; başka her şeyde None (Scapy çözmeli)."""
        if frame[12:14] != b"\x08\x00" or len(frame) < _ETHERNET_HEADER + _IPV4_HEADER or frame[14] != 0x45:
            return None
        total_length, position, protocol = _IPV4_FIELDS.unpack_from(frame, _ETHERNET_HEADER + 2)
        if not position & 0x3FFF or protocol not in (_ICMP_NUMBER, _TCP_NUMBER, _UDP_NUMBER):
            return None
        offset = (position & 0x1FFF) * 8
        if offset:
            # Taşıma başlığı ilk parçadadır; bu parçanın portu bilinmez.
            fields = HeaderFields(
                _address(frame[26:30]), _address(frame[30:34]), False, config.PROTOCOL_MAP[protocol],
                None, None, None, None,
            )
        else:
            fields = self.read(frame[:20] + bytes((frame[20] & 0xDF,)) + frame[21:])
            if fields is None:
                return None
        data = frame[_ETHERNET_HEADER + _IPV4_HEADER : _ETHERNET_HEADER + total_length]
        return Fragment(fields, protocol, frame[18] << 8 | frame[19], offset, bool(position & 0x2000), data)


# Bir bağlantının bütün paketleri aynı port çiftini taşır.
@lru_cache(maxsize=65536)
def application_from_ports(
    src_port: int | None, dst_port: int | None, transport_protocol: str | None
) -> str | None:
    """Uygulama protokolünü yalnızca port numaralarından kestirir.

    `transport_protocol` dikkate alınır: HTTP/TLS/SSH/FTP
    yalnızca TCP üzerinde anlamlıdır. Bunun kontrol edilmemesi, günümüzde
    çok yaygın olan QUIC/HTTP3 trafiğini (UDP/443, örn. Cloudflare/Google
    CDN'leri) "TLS" olarak yanlış sınıflandırıyordu — TLS'in kendisi
    yalnızca TCP üzerinde koşar, QUIC ise kendi (UDP tabanlı) şifreleme
    katmanına sahiptir ve raporlarda ayrı bir protokol olarak görünmelidir.
    """
    ports = {src_port, dst_port} - {None}
    is_tcp = transport_protocol == "TCP"

    if 53 in ports:
        return "DNS"
    if (443 in ports or 8443 in ports) and not is_tcp:
        return "QUIC"
    if (80 in ports or 8080 in ports) and is_tcp:
        return "HTTP"
    if (443 in ports or 8443 in ports) and is_tcp:
        return "TLS"
    if 22 in ports and is_tcp:
        return "SSH"
    if (21 in ports or 20 in ports) and is_tcp:
        return "FTP"
    if 67 in ports or 68 in ports:
        return "DHCP"
    if 123 in ports:
        return "NTP"
    if 161 in ports or 162 in ports:
        return "SNMP"

    return None
