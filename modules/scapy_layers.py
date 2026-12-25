# modules/scapy_layers.py
"""
Automated PCAP Forensic Analysis Tool - Scapy paketinden alan okuma.

Hızlı yolun (`fast_headers`) okuyamadığı paketler buradan geçer: IPv6 uzantıları, sarmallar,
DNS, ICMP, kırpılmış ve bozuk paketler. Fonksiyonlar durum tutmaz, paketi değiştirmez.
"""
from collections.abc import Callable, Iterator
from typing import Any

from scapy.all import ARP, DHCP, DNS, ICMP, IP, NTP, SNMP, TCP, UDP, IPv6, conf
from scapy.fields import PacketListField
from scapy.layers.inet6 import _ICMPv6
from scapy.layers.l2 import CookedLinux, CookedLinuxV2, Dot1AD, Dot1Q, Dot3, Ether, Loopback
from scapy.packet import NoPayload, Packet, Raw, bind_layers

# TLS katmanını güvenli içe aktarma
try:
    from scapy.layers.tls.all import TLS
except (ImportError, ModuleNotFoundError):
    TLS = None

# HTTP katmanını güvenli içe aktarma (modül seviyesinde - performans için;
# her paket için tekrar tekrar import edilmesin diye TLS ile aynı desen).
try:
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
except (ImportError, ModuleNotFoundError):
    HTTP = None
    HTTPRequest = None
    HTTPResponse = None

import config
from modules.fast_dns import read_record
from modules.fast_headers import application_from_ports

# BSD ve macOS loopback'inde IPv6'nın aile numarası işletim sistemine göre değişir; Scapy
# yalnız çalıştığı sisteminkini tanır. Tanınmayınca kaydın tamamı "OTHER" olup TEMİZ çıkıyordu.
for _family in (24, 28, 30):
    bind_layers(Loopback, IPv6, type=_family)

# Eski QinQ türü. Scapy tanımaz; tanınmayınca iki etiketli ağın bütün trafiği incelenmeden geçiyordu.
for _outer, _field in ((Ether, "type"), (Dot1Q, "type"), (Dot1AD, "type"), (CookedLinux, "proto")):
    bind_layers(_outer, Dot1Q, **{_field: 0x9100})

# IP taşıması gereken çerçeve türleri; bunlarda IP başlığı yoksa paket okunamamıştır.
# Diğer türler (STP, LLDP, EAPOL) ağın kendi işidir ve eksik sayılmaz.
_IP_ETHER_TYPES = frozenset({0x0800, 0x86DD, 0x8864})
_MIN_IP_HEADER = 20

# İçinde başka bir ağın trafiğini taşıyan, okunmayan sarmallar. İncelenmedikleri rapora
# yazılmazsa içi saldırı dolu bir kayıt TEMİZ görünür.
_TUNNEL_ETHER_TYPES = {
    0x8847: "MPLS", 0x8848: "MPLS", 0x88E5: "MACsec", 0x88E7: "PBB", 0x894F: "NSH", 0x880B: "PPP",
}
_TUNNEL_PROTOCOLS = frozenset({"IP-in-IP", "IPv6", "GRE", "ESP", "AH", "EtherIP", "L2TPv3", "MPLS-in-IP"})



class _PlainRecord(Packet):
    """Sağlam bir DNS kaydının yalnız kullanılan iki alanı."""

    name = "DNS kaydı"
    __slots__ = ["rdata", "record_type"]

    @property
    def type(self) -> int:
        return self.record_type


def _speed_up_records(field: PacketListField) -> None:
    """Sağlam kayıtlar için Scapy'nin kayıt başına 0,1 ms süren çözümlemesini atlar.

    Son kaydı bozuk tek bir mesaj hızlı yoldan düşer ve önündeki yüzlerce sağlam kaydı da
    Scapy'ye çözdürürdü: 1 MB'lık kayıt 8 saniye. Bozuk kaydın kendisi yine Scapy'nindir.
    """
    dissect_record = field.cls

    def read(data: bytes, **kwargs: Any) -> Packet | None:
        parent = kwargs.get("_parent")
        # İlk kayıt sorunun kendisidir; adı ve tipi Scapy'nin sınıfından okunur.
        if isinstance(parent, DNS) and (message := parent.get_full()) and message.endswith(data):
            found = read_record(message, len(message) - len(data), is_question=field.name == "qd")
            if found is not None:
                record = _PlainRecord()
                record.record_type, record.rdata, end = found
                record.add_payload(conf.padding_layer(message[end:]))
                return record
        return dissect_record(data, **kwargs)

    read.__wrapped__ = dissect_record
    field.cls = read


for _record_list in DNS.fields_desc:
    if isinstance(_record_list, PacketListField):
        _speed_up_records(_record_list)


def _is_vxlan(data: bytes) -> bool:
    return data[0] == 8 and data[1:4] == b"\0\0\0"


# UDP üstündeki sarmallar: port -> (ad, yük gerçekten o sarmal mı). Portu rastgele tutturan
# sıradan bir istemci tünel sanılmasın diye başlık biçimi de aranır.
_UDP_TUNNELS: dict[int, tuple[str, Callable[[bytes], bool]]] = {
    2152: ("GTP-U", lambda data: data[0] >> 4 == 3 and data[1] == 0xFF),
    3544: ("Teredo", lambda data: data[0] >> 4 == 6 or (data[0] == 0 and data[1] in (0, 1))),
    # IPsec anahtar değişimi (IKE) aynı portta 4 sıfır baytla başlar; o, tünel verisi değildir.
    4500: ("ESP (UDP)", lambda data: data[:4] != b"\0\0\0\0"),
    4789: ("VXLAN", _is_vxlan),
    # IPv4, IPv6 ya da köprülenmiş Ethernet taşır.
    6081: ("GENEVE", lambda data: data[0] >> 6 == 0 and data[2:4] in (b"\x08\x00", b"\x86\xdd", b"\x65\x58")),
    8472: ("VXLAN", _is_vxlan),
}


def udp_tunnel(src_port: int | None, dst_port: int | None, payload: bytes) -> str | None:
    """UDP yükü başka bir ağın paketini mi taşıyor? Taşıyorsa sarmalın adı.

    Kaynak porta yalnız NAT arkasındaki istemciye dönen yanıt için bakılır (4500 -> 61234). Hedef
    bilinen bir servisse kaynak port rastlantıdır: 4500'den soran istemcinin DNS sorguları "içi
    incelenmeyen tünel" diye yazılıyordu.
    """
    if src_port is None or dst_port is None:
        return None  # ICMP
    known = _UDP_TUNNELS.get(dst_port) or (_UDP_TUNNELS.get(src_port) if dst_port >= 1024 else None)
    return known[0] if known and len(payload) >= 8 and known[1](payload) else None


def iter_layers(packet: Packet) -> Iterator[Packet]:
    """Paketin katmanlarını dıştan içe dolaşır."""
    layer = packet
    while isinstance(layer, Packet) and not isinstance(layer, NoPayload):
        yield layer
        layer = layer.payload


def read_network_layer(packet: Packet) -> tuple[str | None, str | None, str, bool]:
    """(src_ip, dst_ip, network_protocol, is_ipv6) çıkarır; tünelde DIŞ başlık esastır."""
    for layer in iter_layers(packet):
        if isinstance(layer, IP):
            return layer.src, layer.dst, "IPv4", False
        if isinstance(layer, IPv6):
            return layer.src, layer.dst, "IPv6", True
        if isinstance(layer, ARP):
            # IPv4 dışı ARP'ta Scapy ham bayt döndürür. Adres sayılırsa rapor hiç üretilemez:
            # tek bir paket bütün delil raporunu susturabiliyordu.
            source, target = (ip if isinstance(ip, str) else None for ip in (layer.psrc, layer.pdst))
            return source, target, "ARP", False

    return None, None, config.UNKNOWN_PROTOCOL, False


def _has_inner_ip(packet: Packet) -> bool:
    """Paket başka bir IP paketi taşıyor mu (GRE, IP-IP, 6in4, VXLAN)?"""
    return sum(isinstance(layer, (IP, IPv6)) for layer in iter_layers(packet)) > 1


def find_tunnel_name(packet: Packet, transport_layer: Packet | None, protocol: str | None) -> str | None:
    """İçi okunmayan sarmalın adı; paket sarmal değilse None."""
    if protocol in _TUNNEL_PROTOCOLS:
        return protocol
    if isinstance(transport_layer, UDP) and (
        name := udp_tunnel(transport_layer.sport, transport_layer.dport, transport_layer.original[8:16])
    ):
        return name
    return "IP içinde IP" if _has_inner_ip(packet) else None


def read_transport_layer(packet: Packet) -> tuple[Packet | None, str | None]:
    """(taşıma katmanı, protokol adı) çıkarır.

    Taşıma katmanı, adresleri rapora giren IP başlığına AİT olmalıdır. Düz
    `packet.getlayer(TCP)` iç içe başlıkları da tarar: GRE/IP-in-IP içindeki
    TCP portları dış başlığın IP'leriyle eşleşip hiç var olmamış bir
    bağlantı üretiyordu. İkinci bir IP başlığına gelince durulur.

    Katman çözülemiyorsa (ilk olmayan IP parçası, GRE, ESP ...) IP
    başlığındaki protokol numarası kullanılır; bilgi "UNKNOWN"a düşmez.
    """
    protocol_number: int | None = None
    inside_ip = False
    for layer in iter_layers(packet):
        if isinstance(layer, (IP, IPv6)):
            if inside_ip:
                break
            inside_ip = True
        if isinstance(layer, TCP):
            return layer, "TCP"
        if isinstance(layer, UDP):
            return layer, "UDP"
        if isinstance(layer, ICMP):
            return layer, "ICMP"
        if isinstance(layer, _ICMPv6):
            return layer, "ICMPv6"
        if inside_ip:
            # IPv6 uzantı başlıkları `nh` zinciriyle ilerler.
            if isinstance(layer, IP):
                protocol_number = layer.proto
            elif "nh" in layer.fields:
                protocol_number = layer.nh
    return None, config.PROTOCOL_MAP.get(protocol_number)


def read_application_protocol(
    packet: Packet,
    src_port: int | None,
    dst_port: int | None,
    transport_protocol: str | None,
) -> str | None:
    """Uygulama katmanı protokolünü tespit eder (Scapy katmanları ve port fallback).

    Hiçbir katman tanınmazsa port numarasına bakılır (`application_from_ports`).
    """
    # ICMP hata mesajları, hataya yol açan paketin başlığını ALINTILAR.
    # Alıntılanan DNS/TLS içeriği bu paketin kendi uygulama trafiği değildir.
    if transport_protocol in ("ICMP", "ICMPv6"):
        return None

    if packet.haslayer(DNS):
        return "DNS"
    if packet.haslayer(DHCP):
        return "DHCP"
    if packet.haslayer(NTP):
        return "NTP"
    if packet.haslayer(SNMP):
        return "SNMP"
    if TLS is not None and packet.haslayer(TLS):
        return "TLS"
    if HTTP is not None and (
        packet.haslayer(HTTP) or packet.haslayer(HTTPRequest) or packet.haslayer(HTTPResponse)
    ):
        return "HTTP"

    return application_from_ports(src_port, dst_port, transport_protocol)


# DNS resource record tipleri: A (IPv4) ve AAAA (IPv6). Sadece bu
# tipler bir IP adresine karşılık gelir; CNAME/TXT/NS/MX gibi diğer
# kayıt tipleri rdata alanında IP taşımaz, bu yüzden atlanır.
_DNS_A_AAAA_TYPES = (1, 28)


def read_dns_answers(packet: Packet) -> tuple[tuple[str, str], ...]:
    """DNS yanıt paketlerinden (ip, hostname) eşleşmelerini çıkarır.

    Hostname olarak orijinal SORU adı (qd.qname) kullanılır; bir yanıt
    CNAME zinciri içerse dahi (örn. www.site.com -> cdn.example.net ->
    1.2.3.4), rapor kullanıcısının asıl ilgilendiği "hangi domain bu
    trafiği tetikledi" sorusunun cevabı sorgulanan isimdir, ara CNAME
    değil. Yalnızca DNS YANITLARI (qr == 1) işlenir; sorgu paketlerinde
    henüz bir IP cevabı yoktur.
    """
    dns_layer = packet.getlayer(DNS)
    if dns_layer is None:
        return ()

    try:
        if dns_layer.qr != 1 or not dns_layer.ancount or dns_layer.qd is None:
            return ()
        query_name = dns_layer.qd.qname
        if isinstance(query_name, bytes):
            query_name = query_name.decode("utf-8", errors="backslashreplace")
        query_name = query_name.rstrip(".")
        if not query_name:
            return ()
    except (AttributeError, IndexError, UnicodeDecodeError):
        return ()

    results: list[tuple[str, str]] = []
    # Başlıktaki sayı değil gerçekten çözülen kayıtlar gezilir: 65.535 yanıt yazan 77 baytlık paket
    # 0,3 sn, 1 MB'lık kayıt bir saat sürüyordu.
    for rr in dns_layer.an or ():
        try:
            if rr.type in _DNS_A_AAAA_TYPES and isinstance(rr.rdata, str):
                results.append((rr.rdata, query_name))
        except AttributeError:
            continue

    return tuple(results)


def read_dns_query(packet: Packet) -> tuple[str | None, str | None]:
    """DNS paketlerinden (query ve response) sorgulanan domain adı ve kayıt tipini çıkarır."""
    dns_layer = packet.getlayer(DNS)
    if dns_layer is None:
        return None, None

    try:
        if dns_layer.qd is None:
            return None, None

        query_name = dns_layer.qd.qname
        if isinstance(query_name, bytes):
            query_name = query_name.decode("utf-8", errors="backslashreplace")
        query_name = query_name.rstrip(".")
        if not query_name:
            query_name = None

        # Haritada olmayan bir qtype sessizce kaybolmaz, ham sayısal
        # değeriyle korunur (kanıt kaybı olmaması için).
        qtype_val = dns_layer.qd.qtype
        query_type = (
            config.DNS_QTYPE_MAP.get(qtype_val, str(qtype_val))
            if qtype_val is not None
            else None
        )

        return query_name, query_type
    except (AttributeError, IndexError, UnicodeDecodeError):
        return None, None


def read_tcp_flags(tcp_layer: TCP) -> str:
    """TCP bayraklarını metne dönüştürür."""
    try:
        flags = str(tcp_layer.flags)
        return flags if flags else config.DEFAULT_FLAGS
    except (AttributeError, ValueError):
        return config.DEFAULT_FLAGS


def dissect(raw: bytes, metadata: Any, linktype: int) -> Packet:
    """Ham kaydı Scapy paketine çevirir (`PcapReader.read_packet` ile aynı sonuç).

    Bağlantı tipi bilinmiyorsa ya da çözümleme hata verirse paket atılmaz,
    içeriği ham bayt olarak korunur.
    """
    try:
        packet = conf.l2types.num2layer[linktype](raw)
    except Exception:
        packet = Raw(raw)
    packet.wirelen = metadata.wirelen
    return packet


def is_unread(packet: Packet) -> bool:
    """IP taşıması beklenen ama ağ katmanı okunamayan paket mi?"""
    if len(packet.original) < _MIN_IP_HEADER:
        # Windows'ta alınan kayıtların çoğunda 60 baytlık çerçeveden 4 bayt kalmış tek bir
        # kayıt vardır. Bozuk değil kırpılmıştır; kırpılma notu oranına göre yazılır.
        return False
    if isinstance(packet, (CookedLinux, CookedLinuxV2)):
        return packet.proto in _IP_ETHER_TYPES
    if isinstance(packet, (Ether, Dot3)):
        return getattr(packet, "type", None) in _IP_ETHER_TYPES
    return True


def find_tunnel_ether_type(packet: Packet) -> str | None:
    """IP yerine okunmayan bir sarmal (MPLS, MACsec...) taşıyan çerçevede onun adı."""
    for layer in iter_layers(packet):
        ether_type = layer.fields.get("proto" if isinstance(layer, (CookedLinux, CookedLinuxV2)) else "type")
        if ether_type in _TUNNEL_ETHER_TYPES:
            return _TUNNEL_ETHER_TYPES[ether_type]
    return None
