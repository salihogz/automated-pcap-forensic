# modules/parser.py
"""
Automated PCAP Forensic Analysis Tool - PCAP Parser Module
Akış halinde okuma, UTC epoch zaman damgası ve Dataclass veri yapısı ile PCAP çözümleme.
"""

import gzip
import logging
import sys
import zlib
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import IO, Any

# Scapy standart katmanları
from scapy.all import ARP, DHCP, DNS, ICMP, IP, NTP, SNMP, TCP, UDP, IPv6, RawPcapReader, conf
from scapy.error import Scapy_Exception
from scapy.layers.inet6 import IPv6ExtHdrFragment, _ICMPv6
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
from modules.app_layer.message_streams import Check
from modules.app_layer.reader import AppMessage, AppReader
from modules.app_layer.segments import has_valid_checksum
from modules.fast_headers import HeaderFields, HeaderReader, application_from_ports
from modules.ip_fragments import FragmentAssembler
from modules.mirror_copies import CopyDetector
from modules.models import PacketInfo, build_packet

logger = logging.getLogger(__name__)

_LINKTYPE_ETHERNET = 1
_ETHERNET_HEADER = 14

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


def _udp_tunnel(src_port: int, dst_port: int, payload: bytes) -> str | None:
    """UDP yükü başka bir ağın paketini mi taşıyor? Taşıyorsa sarmalın adı."""
    known = _UDP_TUNNELS.get(dst_port) or _UDP_TUNNELS.get(src_port)
    return known[0] if known and len(payload) >= 8 and known[1](payload) else None


def _intern(value: str | None) -> str | None:
    """Metni intern eder (None ise dokunmaz).

    İki incelik var:

    1. Bu alanların hepsi opsiyoneldir (ör. ICMP paketinde tcp_flags None'dır),
       bu yüzden None kontrolü gerekli.
    2. `str(value)` çağrısı gereksiz görünse de zorunludur: Scapy IP adreslerini
       düz str değil, str'den TÜREYEN `_ScopedIP` olarak döndürür. sys.intern
       alt sınıfları reddeder ("can't intern _ScopedIP"), dolayısıyla önce düz
       str'e indirgenmeleri gerekir. Bu indirgeme ayrıca alt sınıf sarmalayıcısının
       ek yükünü de ortadan kaldırır.
    """
    if isinstance(value, str):
        return sys.intern(str(value))
    return value


def _plausible_wire_length(captured: int, wire_length: int | None) -> int:
    """Paketin AĞDAKİ boyutunu döndürür (yakalanan bayt sayısını değil).

    `tcpdump -s 96` gibi kırpılmış capture'larda ikisi çok farklıdır: 1514
    baytlık paket 96 sayılıyor, hacim istatistikleri ve SEC-EXFIL-001
    trafiği ~15 kat küçük görüyordu. Akla sığmayan bir değer (bozuk kayıt)
    sahte bir sızdırma bulgusu üretmesin diye yok sayılır.
    """
    if isinstance(wire_length, int) and captured < wire_length <= config.MAX_PLAUSIBLE_WIRE_LENGTH:
        return wire_length
    return captured


class _CaptureStream:
    """Capture dosyasını saran ve EKSİK okumayı fark eden salt-okunur akış.

    NEDEN GEREKLİ: Scapy, sonu kesik ya da ortası bozuk bir capture'ı çoğu
    durumda SESSİZCE "dosya bitti" sayar. Analist, delilin yalnızca bir kısmının
    incelendiğini hiçbir yerde göremezdi. Kayıt sınırında olmayan bir dosya
    sonu burada kısa okuma (istenenden az bayt) olarak görünür.
    """

    def __init__(self, path: Path) -> None:
        self.name = str(path)
        self.truncated = False
        self._raw = path.open("rb")
        self._stream: IO[bytes] = self._raw
        # Scapy gzip'i yalnızca kendisine dosya YOLU verildiğinde açar.
        if self._raw.read(2) == b"\x1f\x8b":
            self._stream = gzip.GzipFile(fileobj=self._raw)
        self._raw.seek(0)

    def read(self, size: int = -1) -> bytes:
        try:
            data = self._stream.read(size)
        except (EOFError, zlib.error, gzip.BadGzipFile):  # yarıda kesilmiş ya da bozuk gzip
            self.truncated = True
            return b""
        if 0 < len(data) < size:
            self.truncated = True
        return data

    def has_unread_data(self) -> bool:
        """Okuyucu durduğunda geride veri kaldı mı (dosya ortasında bozuk kayıt)?"""
        return bool(self.read(1))

    def close(self) -> None:
        self._stream.close()
        self._raw.close()


class PCAPParser:
    """PCAP/PCAPNG dosyalarını çözerek PacketInfo nesnelerine dönüştüren kütüphane sınıfı."""

    def __init__(self, file_path: str | Path):
        self.file_path = Path(file_path)
        # parse() sonrasında dolar; bkz. GeneralStatistics.capture_notes.
        self._reset()

    def _reset(self) -> None:
        self.capture_notes: list[str] = []
        self._snapped = self._unread = self._opaque = self._contested = 0
        # Sarmalın adı -> içi incelenmeyen paket sayısı.
        self._tunnels: Counter[str] = Counter()
        self._fragments = FragmentAssembler()
        # Ayna portunun ikinci kez yazdığı, sonuçtan çıkarılan paketler.
        self.duplicate_packets = 0
        self._copies = CopyDetector()
        # Son paketle tamamlanan IP datagramı: (ilk parçanın konumu, birleşik çerçeve).
        self._joined: tuple[int, bytes] | None = None

    def validate_file(self) -> None:
        """Dosya geçerliliğini denetler; hata durumunda Exception fırlatır (Fail-Fast)."""
        if not self.file_path.exists():
            raise FileNotFoundError(f"PCAP dosyası bulunamadı: {self.file_path}")
        if not self.file_path.is_file():
            raise ValueError(f"Belirtilen yol geçerli bir dosya değil: {self.file_path}")
        if self.file_path.suffix.lower() not in config.SUPPORTED_EXTENSIONS:
            raise ValueError(
                f"Desteklenmeyen dosya formatı: {self.file_path.suffix}. "
                f"Desteklenenler: {config.SUPPORTED_EXTENSIONS}"
            )

        self._warn_if_large()

    def _warn_if_large(self) -> None:
        """Çok büyük capture'larda bellek kullanımı hakkında uyarır.

        Ayrıştırma akış halinde yapılır ama PacketInfo nesnelerinin tamamı
        bellekte tutulur (tespit kuralları capture'ın bütününe bakar). Analiz
        REDDEDİLMEZ: meşru büyük capture'ları engellemek adli bir araçta kabul
        edilemez. Amaç yalnızca, işlem OOM ile aniden kesilirse analistin
        sebebini bilmesi.

        Uyarı tek bir sayı yerine ARALIK verir. Bellek paket sayısıyla orantılı
        olduğundan, aynı dosya boyutu paket boyutuna göre çok farklı bellek
        gerektirir: minimum boyutlu (64 bayt) paketlerle dosya boyutunun ~5
        katı, büyük paketlerle ~0,21 katı. Tek bir kötümser çarpan basmak
        (önceki davranış) 1,3 GB'lık gerçek bir capture için "6513 MB
        gerekebilir" diyordu; gerçekte 269 MB kullanıldı. Bu 24 kat sapma,
        analisti gereksiz yere dosyayı bölmeye yönlendirir.
        """
        try:
            size_bytes = self.file_path.stat().st_size
        except OSError:  # pragma: no cover - stat burada pratikte başarısız olmaz
            return

        if size_bytes < config.LARGE_CAPTURE_WARNING_BYTES:
            return

        size_mb = size_bytes / (1024 * 1024)
        typical_mb = size_mb * config.LARGE_CAPTURE_TYPICAL_MEMORY_FACTOR
        worst_case_mb = size_mb * config.LARGE_CAPTURE_WORST_CASE_MEMORY_FACTOR
        logger.warning(
            "Büyük capture (%.0f MB). Paketlerin tamamı bellekte tutulur. "
            "Gereken RAM paket SAYISINA bağlıdır: büyük paketli bir capture'da "
            "~%.0f MB, yalnızca minimum boyutlu (64 bayt) paketlerden oluşan en "
            "kötü durumda ~%.0f MB. Bellek yetersiz kalırsa capture'ı editcap "
            "gibi bir araçla parçalara bölüp ayrı ayrı analiz edin.",
            size_mb,
            typical_mb,
            worst_case_mb,
        )

    @staticmethod
    def _extract_network_layer(packet: Packet) -> tuple[str | None, str | None, str, bool]:
        """(src_ip, dst_ip, network_protocol, is_ipv6) çıkarır; tünelde DIŞ başlık esastır."""
        for layer in PCAPParser._iter_layers(packet):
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

    @staticmethod
    def _iter_layers(packet: Packet) -> Iterator[Packet]:
        """Paketin katmanlarını dıştan içe dolaşır."""
        layer = packet
        while isinstance(layer, Packet) and not isinstance(layer, NoPayload):
            yield layer
            layer = layer.payload

    @staticmethod
    def _has_inner_ip(packet: Packet) -> bool:
        """Paket başka bir IP paketi taşıyor mu (GRE, IP-IP, 6in4, VXLAN)?"""
        return sum(isinstance(layer, (IP, IPv6)) for layer in PCAPParser._iter_layers(packet)) > 1

    @staticmethod
    def _tunnel_name(packet: Packet, transport_layer: Packet | None, protocol: str | None) -> str | None:
        """İçi okunmayan sarmalın adı; paket sarmal değilse None."""
        if protocol in _TUNNEL_PROTOCOLS:
            return protocol
        if isinstance(transport_layer, UDP) and (
            name := _udp_tunnel(transport_layer.sport, transport_layer.dport, transport_layer.original[8:16])
        ):
            return name
        return "IP içinde IP" if PCAPParser._has_inner_ip(packet) else None

    @staticmethod
    def _extract_transport_layer(packet: Packet) -> tuple[Packet | None, str | None]:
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
        for layer in PCAPParser._iter_layers(packet):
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

    @staticmethod
    def _extract_application_protocol(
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

    @staticmethod
    def _extract_dns_answers(packet: Packet) -> tuple[tuple[str, str], ...]:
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
        for i in range(dns_layer.ancount):
            try:
                rr = dns_layer.an[i]
                if rr.type in PCAPParser._DNS_A_AAAA_TYPES and isinstance(rr.rdata, str):
                    results.append((rr.rdata, query_name))
            except (AttributeError, IndexError):
                continue

        return tuple(results)

    @staticmethod
    def _extract_dns_query_info(packet: Packet) -> tuple[str | None, str | None]:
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

    @staticmethod
    def _extract_tcp_flags(tcp_layer: TCP) -> str:
        """TCP bayraklarını metne dönüştürür."""
        try:
            flags = str(tcp_layer.flags)
            return flags if flags else config.DEFAULT_FLAGS
        except (AttributeError, ValueError):
            return config.DEFAULT_FLAGS

    @staticmethod
    def _dissect(raw: bytes, metadata: Any, linktype: int) -> Packet:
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

    @staticmethod
    def _is_unread(packet: Packet) -> bool:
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

    @staticmethod
    def _epoch_time(metadata: Any, nano: bool) -> float | None:
        """Kaydın zaman damgası; pcapng "simple packet" blokları gibi damgasız kayıtta None.

        Tam sayı bölmesi doğru yuvarlanır; Scapy'nin Decimal hesabıyla aynı
        değeri verir ama çok daha ucuzdur.
        """
        if hasattr(metadata, "tshigh"):
            if metadata.tshigh is None:
                return None
            return ((metadata.tshigh << 32) + metadata.tslow) / metadata.tsresol
        resolution = 10**9 if nano else 10**6
        return (metadata.sec * resolution + metadata.usec) / resolution

    def _parse_record(
        self, raw: bytes, metadata: Any, reader: Any, headers: HeaderReader, index: int,
        apps: AppReader,
    ) -> PacketInfo:
        """Okuyucudan gelen tek bir ham kaydı PacketInfo'ya dönüştürür.

        Sıradan TCP/UDP paketleri `HeaderReader` ile, geri kalan her şey Scapy ile
        çözülür. Hızlı yoldaki beklenmedik bir hata paketi düşürmez, Scapy'ye bırakır.
        """
        linktype = getattr(metadata, "linktype", None)
        if linktype is None:
            linktype = reader.linktype
        epoch_time = self._epoch_time(metadata, getattr(reader, "nano", False))
        if len(raw) < (metadata.wirelen or 0):
            self._snapped += 1

        is_copy = epoch_time is not None and self._copies.feed(raw, linktype, apps.messages.position, epoch_time)
        if linktype == _LINKTYPE_ETHERNET and epoch_time is not None:
            try:
                fields = headers.read(raw)
            except Exception as err:
                logger.debug("Paket #%d hızlı yolda okunamadı, Scapy'ye bırakılıyor: %s", index, err)
                fields = None
            if fields is not None:
                return self._from_headers(fields, raw, metadata, epoch_time, index, apps)

        packet = self._dissect(raw, metadata, linktype)
        if epoch_time is not None:
            packet.time = epoch_time
        info = self._parse_single_packet(packet, index, apps)
        if info.network_protocol != config.UNKNOWN_PROTOCOL:
            # Biten datagramın son parçasının kopyası, hiç tamamlanmayacak yeni bir datagram açardı.
            is_fragment = not is_copy and self._collect_fragment(packet, apps.messages.position, info.epoch_time)
            if not is_fragment and not is_copy and info.src_port is None and info.transport_protocol in ("TCP", "UDP"):
                self._opaque += 1
        elif name := self._tunnel_ether_type(packet):
            self._tunnels[name] += 1
        elif self._is_unread(packet):
            self._unread += 1
        return info

    @staticmethod
    def _tunnel_ether_type(packet: Packet) -> str | None:
        """IP yerine okunmayan bir sarmal (MPLS, MACsec...) taşıyan çerçevede onun adı."""
        for layer in PCAPParser._iter_layers(packet):
            ether_type = layer.fields.get("proto" if isinstance(layer, (CookedLinux, CookedLinuxV2)) else "type")
            if ether_type in _TUNNEL_ETHER_TYPES:
                return _TUNNEL_ETHER_TYPES[ether_type]
        return None

    def _collect_fragment(self, packet: Packet, position: int, epoch_time: float) -> bool:
        """Paket bir IP parçası mı? Öyleyse biriktirir; datagram tamamlanınca `_joined`e yazar."""
        network = next((layer for layer in self._iter_layers(packet) if isinstance(layer, (IP, IPv6))), None)
        if network is None:
            return False
        raw = network.original
        if isinstance(network, IP):
            offset, more, protocol, identity = network.frag * 8, bool(network.flags.MF), network.proto, network.id
            data = raw[(raw[0] & 0x0F) * 4 : int.from_bytes(raw[2:4])]
        else:
            header = network.getlayer(IPv6ExtHdrFragment)
            if header is None:
                return False
            offset, more, protocol, identity = header.offset * 8, bool(header.m), header.nh, header.id
            data = raw[len(raw) - len(header.original) + 8 : 40 + int.from_bytes(raw[4:6])]
        if not offset and not more:
            return False
        joined = self._fragments.feed(
            (network.src, network.dst, protocol, identity), offset, data, more, position, epoch_time
        )
        if joined is None:
            return True
        first, whole = joined
        if isinstance(network, IPv6):
            header = b"\x60\0\0\0" + len(whole).to_bytes(2) + bytes((protocol, 64)) + raw[8:40]
            self._joined = first, bytes(12) + b"\x86\xdd" + header + whole
        elif len(whole) <= 0xFFFF - 20:
            header = b"\x45\0" + (20 + len(whole)).to_bytes(2) + bytes(4) + bytes((64, protocol, 0, 0)) + raw[12:20]
            self._joined = first, bytes(12) + b"\x08\0" + header + whole
        return True

    def _apply_joined(self, parsed: list[PacketInfo], headers: HeaderReader, apps: AppReader) -> None:
        """Birleşen datagramın taşıma ve uygulama bilgisini ilk parçasının paketine yazar.

        Paket sayısı, zamanı ve boyu değişmez: kayıtta gerçekten o parçalar vardır.
        """
        (position, frame), self._joined = self._joined, None
        first = parsed[position]
        here, apps.messages.position = apps.messages.position, position
        metadata = SimpleNamespace(wirelen=len(frame))
        try:
            fields = headers.read(frame)
            if fields is None and (first.transport_protocol, first.application_protocol) == ("UDP", "SNMP"):
                # Portlar ilk parçada okundu, gerisini `read_udp` veriyor. Scapy bütünü ASN.1 olarak bir
                # daha çözseydi 161. porta giden çöp selinde ayrıştırma süresi ikiye katlanırdı. Öbür
                # portlara genişletilemez: 5353'te DNS alanları ancak bütünden okunur.
                payload = frame[_ETHERNET_HEADER + (40 if first.is_ipv6 else 20) + 8 :]
                app = self._read_app(
                    apps, "UDP", first.src_ip, first.src_port, first.dst_ip, first.dst_port, 0, payload
                )
                parsed[position] = replace(first, app=app)
                return
            if fields is not None:
                whole = self._from_headers(fields, frame, metadata, first.epoch_time, first.id, apps)
            else:
                packet = self._dissect(frame, metadata, _LINKTYPE_ETHERNET)
                packet.time = first.epoch_time
                whole = self._parse_single_packet(packet, first.id, apps)
        finally:
            apps.messages.position = here
        parsed[position] = replace(whole, length=first.length)

    def _from_headers(
        self, fields: HeaderFields, raw: bytes, metadata: Any, epoch_time: float, index: int,
        apps: AppReader,
    ) -> PacketInfo:
        """Hızlı yolda okunan alanlardan PacketInfo kurar."""
        # Her pakette çalışır: alanlar tek seferde açılır, yük ancak bir okuyucu
        # gerçekten istiyorsa kopyalanır.
        (
            src_ip, dst_ip, is_ipv6, transport, application, src_port, dst_port, flags,
            dns, icmp_type, start, end, transport_start,
        ) = fields
        app: AppMessage | None = None
        sequence = 0
        if flags is not None and "S" in flags:
            sequence = int.from_bytes(raw[transport_start + 4 : transport_start + 8])
            apps.begin(src_ip, src_port, dst_ip, dst_port, sequence)
        if end > start and apps.wants(transport, src_ip, src_port, dst_ip, dst_port, raw[start]):
            check = None
            if transport == "TCP":
                # SYN'in kendisi de bir sıra numarası tüketir (TCP Fast Open veriyi SYN'de taşır).
                sequence = int.from_bytes(raw[transport_start + 4 : transport_start + 8]) + ("S" in flags)
                check = partial(has_valid_checksum, src_ip, dst_ip, raw, transport_start, end)
            app = PCAPParser._read_app(
                apps, transport, src_ip, src_port, dst_ip, dst_port, sequence, raw[start:end], check
            )
        if flags is None and (name := _udp_tunnel(src_port, dst_port, raw[start:min(end, start + 8)])):
            self._tunnels[name] += 1
        # Sıra PacketInfo'nun alan sırasıdır.
        header = (
            index, epoch_time, src_ip, dst_ip, is_ipv6, "IPv6" if is_ipv6 else "IPv4", transport, application,
            _plausible_wire_length(len(raw), metadata.wirelen), src_port, dst_port, flags,
        )
        if dns is None:
            return build_packet(*header, (), None, None, False, icmp_type, None, None, app)
        return build_packet(
            *header, dns.answers, sys.intern(dns.query_name), sys.intern(dns.query_type), dns.is_response,
            icmp_type, dns.rcode, dns.transaction_id, app,
        )

    @staticmethod
    def _read_app(
        apps: AppReader, transport: str | None, src_ip: str | None, src_port: int | None,
        dst_ip: str | None, dst_port: int | None, sequence: int, payload: bytes, check: Check | None = None,
    ) -> AppMessage | None:
        """Uygulama bilgisi ek kanıttır: okunamaması paketi düşürmemeli."""
        try:
            if transport == "TCP":
                return apps.read_tcp(src_ip, src_port, dst_ip, dst_port, sequence, payload, check) if payload else None
            if transport == "UDP":
                return apps.read_udp(src_port, dst_port, payload)
        except Exception as err:
            logger.warning("Uygulama katmanı okunamadı, paket başlık bilgisiyle tutuluyor: %s", err)
        return None

    @staticmethod
    def _read_scapy_app(
        apps: AppReader, packet: Packet, transport_layer: Packet | None, src_ip: str | None, dst_ip: str | None
    ) -> AppMessage | None:
        """Scapy yolundaki paketin uygulama bilgisi.

        `original` ağdan gelen baytlardır. `bytes(layer)` paketi yeniden kurar;
        bozuk alanları düzeltip kanıtı değiştirebilirdi.
        """
        try:
            if transport_layer is None:
                arp = packet.getlayer(ARP)
                return apps.read_arp(arp.original) if arp is not None else None
            original = transport_layer.original
            if isinstance(transport_layer, TCP):
                header_length = (original[12] >> 4) * 4 if len(original) > 12 else len(original)
                ends = src_ip, transport_layer.sport, dst_ip, transport_layer.dport
                sequence = transport_layer.seq
                if "S" in transport_layer.flags:
                    apps.begin(*ends, sequence)
                    sequence += 1
                return PCAPParser._read_app(
                    apps, "TCP", *ends, sequence, original[max(header_length, 20) :],
                    partial(has_valid_checksum, src_ip, dst_ip, original),
                )
            if isinstance(transport_layer, UDP):
                return PCAPParser._read_app(
                    apps, "UDP", src_ip, transport_layer.sport, dst_ip, transport_layer.dport, 0, original[8:]
                )
            return apps.read_icmpv6(original) if isinstance(transport_layer, _ICMPv6) else None
        except Exception as err:
            logger.warning("Uygulama katmanı okunamadı, paket başlık bilgisiyle tutuluyor: %s", err)
            return None

    def _parse_single_packet(self, packet: Packet, index: int, apps: AppReader | None = None) -> PacketInfo:
        """Tek bir Scapy paketini PacketInfo dataclass modeline dönüştürür."""
        try:
            epoch_time = float(packet.time)
        except (ValueError, OverflowError, OSError, TypeError) as e:
            logger.warning("Paket #%d için hatalı timestamp atlandı: %s", index, e)
            epoch_time = 0.0

        src_ip, dst_ip, network_protocol, is_ipv6 = self._extract_network_layer(packet)

        src_port: int | None = None
        dst_port: int | None = None
        tcp_flags: str | None = None
        icmp_type: int | None = None

        transport_layer, transport_protocol = self._extract_transport_layer(packet)
        # ICMP hatası, hataya yol açan paketi alıntılar; o bir tünel değildir.
        if transport_protocol not in ("TCP", "ICMP", "ICMPv6") and (
            name := self._tunnel_name(packet, transport_layer, transport_protocol)
        ):
            self._tunnels[name] += 1
        if isinstance(transport_layer, (TCP, UDP)):
            src_port = int(transport_layer.sport)
            dst_port = int(transport_layer.dport)
            if isinstance(transport_layer, TCP):
                tcp_flags = self._extract_tcp_flags(transport_layer)
        elif transport_layer is not None:
            raw_type = getattr(transport_layer, "type", None)
            icmp_type = int(raw_type) if raw_type is not None else None

        application_protocol = self._extract_application_protocol(
            packet, src_port, dst_port, transport_protocol
        )

        dns_answers = ()
        dns_query_name = None
        dns_query_type = None
        dns_is_response = False
        dns_rcode = dns_transaction_id = None

        if application_protocol == "DNS":
            dns_answers = self._extract_dns_answers(packet)
            dns_query_name, dns_query_type = self._extract_dns_query_info(packet)
            dns_layer = packet.getlayer(DNS)
            dns_is_response = dns_layer is not None and dns_layer.qr == 1
            if dns_layer is not None:
                dns_rcode, dns_transaction_id = int(dns_layer.rcode), int(dns_layer.id)

        return PacketInfo(
            id=index,
            epoch_time=epoch_time,
            # Bellek: bu alanlar milyonlarca pakette tekrar eden, küçük bir
            # değer kümesinden gelir (bir capture'da tipik olarak birkaç yüz
            # farklı IP, tek haneli sayıda protokol ve bayrak kombinasyonu).
            # Scapy her paket için AYRI bir str nesnesi ürettiğinden, intern
            # edilmezlerse aynı metin milyonlarca kez kopyalanır: 300 bin
            # paketlik bir ölçümde tutulan 121 MB'ın 76 MB'ı bu kopyalardı,
            # oysa benzersiz değerlerin toplamı 3 MB idi. _intern paylaşılan
            # tek bir nesneye işaret ettirir; PacketInfo frozen olduğu için
            # paylaşım güvenlidir.
            src_ip=_intern(src_ip),
            dst_ip=_intern(dst_ip),
            is_ipv6=is_ipv6,
            network_protocol=_intern(network_protocol),
            transport_protocol=_intern(transport_protocol),
            application_protocol=_intern(application_protocol),
            length=_plausible_wire_length(len(packet), getattr(packet, "wirelen", None)),
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=_intern(tcp_flags),
            dns_answers=dns_answers,
            dns_query_name=_intern(dns_query_name),
            dns_query_type=_intern(dns_query_type),
            dns_is_response=dns_is_response,
            icmp_type=icmp_type,
            dns_rcode=dns_rcode,
            dns_transaction_id=dns_transaction_id,
            app=self._read_scapy_app(apps or AppReader(), packet, transport_layer, src_ip, dst_ip),
        )

    def parse(self) -> list[PacketInfo]:
        """PCAP dosyasını RawPcapReader ile akış halinde okur ve PacketInfo listesi döndürür.

        Akış yarıda kesilirse o ana kadar okunan paketler KORUNUR ve durum
        `capture_notes` ile raporlara taşınır: Ctrl+C ile durdurulmuş ya da
        diski dolmuş bir yakalama yaygındır ve sağlam kısmı hâlâ delildir.
        Hiç paket okunamadıysa dosya geçersizdir, RuntimeError fırlatılır.
        """
        self.validate_file()
        logger.info("PCAP akış okuması başlatılıyor: %s", self.file_path.name)
        self._reset()
        parsed_packets: list[PacketInfo] = []
        packet_count = 0
        stream: _CaptureStream | None = None
        incomplete = False
        apps = AppReader()
        try:
            stream = _CaptureStream(self.file_path)
            headers = HeaderReader()
            with RawPcapReader(stream) as reader:
                for raw, metadata in reader:
                    if not raw and metadata.wirelen:
                        # Dosya tam kayıt başlığından sonra bitmiş; Scapy boş paket verir.
                        stream.truncated = True
                        break
                    packet_count += 1
                    apps.messages.position = len(parsed_packets)
                    try:
                        parsed_packets.append(self._parse_record(raw, metadata, reader, headers, packet_count, apps))
                    except Exception as pkt_err:
                        logger.warning("Paket #%d işlenirken hata oluştu, atlanıyor: %s", packet_count, pkt_err)
                        self._joined = None
                    if self._joined is not None:
                        self._apply_joined(parsed_packets, headers, apps)
                incomplete = stream.truncated or stream.has_unread_data()
        except (Scapy_Exception, OSError, ValueError, TypeError) as stream_err:
            if not parsed_packets:
                logger.error("PCAP okuma akışı kritik hatayla kesildi: %s", stream_err)
                raise RuntimeError(f"PCAP okuma hatası: {stream_err}") from stream_err
            logger.error("PCAP okuma akışı paket #%d sonrasında kesildi: %s", packet_count, stream_err)
            incomplete = True
        finally:
            if stream is not None:
                stream.close()

        # Bölünmüş mesajın bütünü, ilk parçasını taşıyan pakete yazılır.
        # Çözümlenirken hata veren paketin yeri yoktur.
        count = len(parsed_packets)
        for position, message in apps.messages.settle(lambda at: parsed_packets[at].app if at < count else None):
            if position < count:
                parsed_packets[position] = replace(parsed_packets[position], app=message)
        self._contested = apps.messages.contested

        self._collect_capture_notes(parsed_packets, packet_count, incomplete)
        if copies := self._copies.confirm(parsed_packets):
            self.duplicate_packets = len(copies)
            parsed_packets = [packet for at, packet in enumerate(parsed_packets) if at not in copies]
            logger.info("%d paket başka bir paketin ikinci kopyası; sayımlara katılmadı.", len(copies))
        logger.info(
            "Ayrıştırma tamamlandı. Toplam %d / %d paket işlendi.",
            len(parsed_packets), packet_count,
        )
        return parsed_packets

    def _collect_capture_notes(
        self, parsed_packets: list[PacketInfo], packet_count: int, incomplete: bool
    ) -> None:
        """Delilin eksik işlendiği durumları analiste yönelik notlara çevirir."""
        if incomplete:
            self.capture_notes.append(
                f"Capture dosyası kesik ya da bozuk: okuma paket #{packet_count} sonrasında durdu. "
                "Bu rapor yalnızca o noktaya kadarki trafiği kapsar."
            )
        skipped = packet_count - len(parsed_packets)
        if skipped:
            self.capture_notes.append(f"{skipped} paket çözümlenemediği için analize dahil edilmedi.")
        untimed = sum(1 for p in parsed_packets if p.epoch_time <= 0)
        if untimed:
            self.capture_notes.append(
                f"{untimed} paketin zaman damgası okunamadı; zamana dayalı kurallar bu paketleri değerlendirmedi."
            )
        if self._unread:
            self.capture_notes.append(
                f"{self._unread} / {packet_count} paketin ağ katmanı okunamadı (desteklenmeyen bağlantı türü "
                "ya da bozuk içerik); kurallar bu paketleri değerlendiremedi."
            )
        if self._opaque:
            self.capture_notes.append(
                f"{self._opaque} / {packet_count} paketin TCP ya da UDP başlığı okunamadı (araya giren AH gibi bir "
                "uzantı başlığı, kırpılmış ya da bozuk içerik); porta ve içeriğe bakan kurallar bu paketleri görmedi."
            )
        if self._tunnels:
            self.capture_notes.append(
                f"{self._tunnels.total()} / {packet_count} paket başka bir ağın trafiğini taşıyor "
                f"({', '.join(name for name, _ in self._tunnels.most_common())}); yalnız dış başlık "
                "değerlendirildi, tünelin içindeki trafik incelenmedi."
            )
        self._fragments.finish()
        if self._fragments.rejected:
            self.capture_notes.append(
                f"{self._fragments.rejected} IP parçası birbiriyle çeliştiği, kesik olduğu ya da sınırı aştığı için "
                "birleştirilmedi; taşıdıkları trafik incelenmedi. İncelemeden kaçma denemesi olabilir."
            )
        if self._fragments.incomplete > packet_count * config.INCOMPLETE_FRAGMENT_NOTE_RATIO:
            self.capture_notes.append(
                f"{self._fragments.incomplete} / {packet_count} paket, kalanı kayıtta olmayan bir IP parçası; "
                "içeriklerine bakan kurallar bu paketlerde çalışamadı."
            )
        if self._contested:
            self.capture_notes.append(
                f"{self._contested} TCP parçası aynı baytları farklı içerikle taşıyor. Sağlaması hatalı olan "
                "elendi, ayırt edilemeyende ilk gelen esas alındı; incelemeyi yanıltma denemesi olabilir."
            )
        if self._snapped > packet_count * config.SNAPPED_PACKET_NOTE_RATIO:
            self.capture_notes.append(
                f"{self._snapped} / {packet_count} paket yakalanırken kırpılmış; içeriğe bakan kurallar (web, DNS, "
                "TLS, parola) bu paketlerde çalışamamış olabilir."
            )
        for note in self.capture_notes:
            logger.warning("%s", note)
