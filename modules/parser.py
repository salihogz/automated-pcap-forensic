# modules/parser.py
"""
Automated PCAP Forensic Analysis Tool - PCAP Parser Module
Akış halinde okuma, UTC epoch zaman damgası ve Dataclass veri yapısı ile PCAP çözümleme.
"""

import logging
import sys
from collections import Counter
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any

# Scapy standart katmanları
from scapy.all import ARP, DNS, IP, TCP, UDP, IPv6, RawPcapReader
from scapy.error import Scapy_Exception
from scapy.layers.inet6 import IPv6ExtHdrFragment, _ICMPv6
from scapy.packet import Packet

import config
from modules.app_layer.message_streams import Check
from modules.app_layer.reader import AppMessage, AppReader
from modules.app_layer.segments import has_valid_checksum
from modules.capture_stream import CaptureStream, apply_interface_offsets
from modules.fast_dns import read_moved_dns
from modules.fast_headers import HeaderFields, HeaderReader, as_ethernet
from modules.ip_fragments import FragmentAssembler
from modules.mirror_copies import CopyDetector
from modules.models import PacketInfo, build_packet
from modules.scapy_layers import (
    dissect,
    find_tunnel_ether_type,
    find_tunnel_name,
    is_unread,
    iter_layers,
    read_application_protocol,
    read_dns_answers,
    read_dns_query,
    read_network_layer,
    read_tcp_flags,
    read_transport_layer,
    udp_tunnel,
)

logger = logging.getLogger(__name__)

_LINKTYPE_ETHERNET = 1
_ETHERNET_HEADER = 14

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

# Saniyenin trilyonda biri: hiçbir yakalama aracı daha incesini yazmaz.
_FINEST_RESOLUTION = 10**12
_MAX_TINY = 1024


class PCAPParser:
    """PCAP/PCAPNG dosyalarını çözerek PacketInfo nesnelerine dönüştüren kütüphane sınıfı."""

    def __init__(self, file_path: str | Path):
        self.file_path = Path(file_path)
        # parse() sonrasında dolar; bkz. GeneralStatistics.capture_notes.
        self._reset()

    def _reset(self) -> None:
        self.capture_notes: list[str] = []
        self._cut_record = False
        self._snapped = self._unread = self._opaque = self._contested = 0
        # Sarmalın adı -> içi incelenmeyen paket sayısı.
        self._tunnels: Counter[str] = Counter()
        self._fragments = FragmentAssembler()
        # Ayna portunun ikinci kez yazdığı, sonuçtan çıkarılan paketler.
        self.duplicate_packets = 0
        self._copies = CopyDetector()
        # Son paketle tamamlanan IP datagramı: (ilk parçanın konumu, birleşik çerçeve).
        self._joined: tuple[int, bytes] | None = None
        # Çerçeve başlığından kısa kayıtlar: (içerik, bağlantı türü) -> sonuç.
        self._tiny: dict[tuple[bytes, int], PacketInfo] = {}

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
        """Çok büyük kayıtta bellek için uyarır; analizi REDDETMEZ.

        Tek sayı değil ARALIK verir: aynı dosya boyutu, paket boyutuna göre çok farklı bellek ister
        (bkz. `config.LARGE_CAPTURE_WARNING_BYTES`). Tek kötümser çarpan, gerçekte 269 MB isteyen
        1,3 GB'lık bir kayıt için "6513 MB gerekebilir" demişti.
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
    def _epoch_time(metadata: Any, nano: bool) -> float | None:
        """Kaydın zaman damgası; pcapng "simple packet" blokları gibi damgasız kayıtta None.

        Tam sayı bölmesi doğru yuvarlanır; Scapy'nin Decimal hesabıyla aynı
        değeri verir ama çok daha ucuzdur.
        """
        if hasattr(metadata, "tshigh"):
            if metadata.tshigh is None:
                return None
            if metadata.tsresol > _FINEST_RESOLUTION:
                return 0.0  # bozuk çözünürlük alanı bütün paketleri 1970'in ilk anına sıkıştırırdı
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
        frame = raw if linktype == _LINKTYPE_ETHERNET else as_ethernet(raw, linktype)
        if epoch_time is not None and frame is not None:
            fragment = None
            try:
                fields = headers.read(frame)
                if fields is None and (fragment := headers.read_fragment(frame)) is not None:
                    fields = fragment.fields
            except Exception as err:
                logger.debug("Paket #%d hızlı yolda okunamadı, Scapy'ye bırakılıyor: %s", index, err)
                fields = None
            if fields is not None:
                length = _plausible_wire_length(len(raw), metadata.wirelen)
                info = self._from_headers(fields, frame, length, epoch_time, index, apps)
                if fragment is not None and not is_copy:
                    key = (info.src_ip, info.dst_ip, fragment.protocol, fragment.identity)
                    self._join_fragment(
                        key, fragment.offset, fragment.data, fragment.more, frame[_ETHERNET_HEADER:], False,
                        apps.messages.position, epoch_time,
                    )
                return info

        is_tiny = len(raw) < _ETHERNET_HEADER and epoch_time is not None
        if is_tiny and (known := self._tiny.get((raw, linktype))) is not None:
            return replace(known, id=index, epoch_time=epoch_time)
        packet = dissect(raw, metadata, linktype)
        if epoch_time is not None:
            packet.time = epoch_time
        info = self._parse_single_packet(packet, index, apps)
        if info.network_protocol != config.UNKNOWN_PROTOCOL:
            # Biten datagramın son parçasının kopyası, hiç tamamlanmayacak yeni bir datagram açardı.
            is_fragment = not is_copy and self._collect_fragment(packet, apps.messages.position, info.epoch_time)
            if not is_fragment and not is_copy and info.src_port is None and info.transport_protocol in ("TCP", "UDP"):
                self._opaque += 1
        elif name := find_tunnel_ether_type(packet):
            self._tunnels[name] += 1
        elif is_unread(packet):
            self._unread += 1
        elif is_tiny and not metadata.wirelen > len(raw) and len(self._tiny) < _MAX_TINY:
            self._tiny[raw, linktype] = info
        return info

    def _collect_fragment(self, packet: Packet, position: int, epoch_time: float) -> bool:
        """Paket bir IP parçası mı? Öyleyse biriktirir; datagram tamamlanınca `_joined`e yazar."""
        network = next((layer for layer in iter_layers(packet) if isinstance(layer, (IP, IPv6))), None)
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
        # `str`: Scapy'nin adres sınıfı, hızlı yoldan gelen aynı adrese eşit sayılmayabilir.
        key = (str(network.src), str(network.dst), protocol, identity)
        self._join_fragment(key, offset, data, more, raw, isinstance(network, IPv6), position, epoch_time)
        return True

    def _join_fragment(
        self, key: tuple[str, str, int, int], offset: int, data: bytes, more: bool, raw: bytes, is_ipv6: bool,
        position: int, epoch_time: float,
    ) -> None:
        """Parçayı biriktirir; datagram tamamlandıysa `raw`ın IP adresleriyle bütün bir çerçeve kurar."""
        joined = self._fragments.feed(key, offset, data, more, position, epoch_time)
        if joined is None:
            return
        protocol = key[2]
        first, whole = joined
        if is_ipv6:
            header = b"\x60\0\0\0" + len(whole).to_bytes(2) + bytes((protocol, 64)) + raw[8:40]
            self._joined = first, bytes(12) + b"\x86\xdd" + header + whole
        elif len(whole) <= 0xFFFF - 20:
            header = b"\x45\0" + (20 + len(whole)).to_bytes(2) + bytes(4) + bytes((64, protocol, 0, 0)) + raw[12:20]
            self._joined = first, bytes(12) + b"\x08\0" + header + whole

    def _apply_joined(self, parsed: list[PacketInfo], headers: HeaderReader, apps: AppReader) -> None:
        """Birleşen datagramın taşıma ve uygulama bilgisini ilk parçasının paketine yazar.

        Paket sayısı, zamanı ve boyu değişmez: kayıtta gerçekten o parçalar vardır.
        """
        (position, frame), self._joined = self._joined, None
        first = parsed[position]
        here, apps.messages.position = apps.messages.position, position
        try:
            fields = headers.read(frame)
            if fields is not None:
                whole = self._from_headers(fields, frame, first.length, first.epoch_time, first.id, apps)
            else:
                packet = dissect(frame, SimpleNamespace(wirelen=len(frame)), _LINKTYPE_ETHERNET)
                packet.time = first.epoch_time
                whole = self._parse_single_packet(packet, first.id, apps)
        finally:
            apps.messages.position = here
        parsed[position] = replace(whole, length=first.length)

    def _from_headers(
        self, fields: HeaderFields, raw: bytes, length: int, epoch_time: float, index: int,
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
        if flags is None and (name := udp_tunnel(src_port, dst_port, raw[start:min(end, start + 8)])):
            self._tunnels[name] += 1
        # Sıra PacketInfo'nun alan sırasıdır.
        header = (
            index, epoch_time, src_ip, dst_ip, is_ipv6, "IPv6" if is_ipv6 else "IPv4", transport, application,
            length, src_port, dst_port, flags,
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

        src_ip, dst_ip, network_protocol, is_ipv6 = read_network_layer(packet)

        src_port: int | None = None
        dst_port: int | None = None
        tcp_flags: str | None = None
        icmp_type: int | None = None

        transport_layer, transport_protocol = read_transport_layer(packet)
        # ICMP hatası, hataya yol açan paketi alıntılar; o bir tünel değildir.
        if transport_protocol not in ("TCP", "ICMP", "ICMPv6") and (
            name := find_tunnel_name(packet, transport_layer, transport_protocol)
        ):
            self._tunnels[name] += 1
        if isinstance(transport_layer, (TCP, UDP)):
            src_port = int(transport_layer.sport)
            dst_port = int(transport_layer.dport)
            if isinstance(transport_layer, TCP):
                tcp_flags = read_tcp_flags(transport_layer)
        elif transport_layer is not None:
            raw_type = getattr(transport_layer, "type", None)
            icmp_type = int(raw_type) if raw_type is not None else None

        application_protocol = read_application_protocol(
            packet, src_port, dst_port, transport_protocol
        )

        dns_answers = ()
        dns_query_name = None
        dns_query_type = None
        dns_is_response = False
        dns_rcode = dns_transaction_id = None

        moved = None
        if application_protocol is None and isinstance(transport_layer, UDP) and (
            transport_layer.len == len(transport_layer.original)
        ):
            moved = read_moved_dns(src_port or 0, dst_port or 0, transport_layer.original[8:])
        if moved is not None:
            application_protocol = "DNS"
            dns_query_name, dns_query_type, dns_is_response, dns_answers, dns_rcode, dns_transaction_id = moved
        elif application_protocol == "DNS":
            dns_answers = read_dns_answers(packet)
            dns_query_name, dns_query_type = read_dns_query(packet)
            dns_layer = packet.getlayer(DNS)
            dns_is_response = dns_layer is not None and dns_layer.qr == 1
            if dns_layer is not None:
                dns_rcode, dns_transaction_id = int(dns_layer.rcode), int(dns_layer.id)

        return PacketInfo(
            id=index,
            epoch_time=epoch_time,
            # Bu alanlar küçük bir değer kümesinden gelir ama Scapy her pakette yeni bir str üretir.
            # 300 bin paketlik ölçümde tutulan 121 MB'ın 76 MB'ı böyle kopyalardı; _intern hepsini tek
            # nesneye bağlar.
            src_ip=_intern(src_ip),
            dst_ip=_intern(dst_ip),
            is_ipv6=is_ipv6,
            network_protocol=_intern(network_protocol),
            transport_protocol=_intern(transport_protocol),
            application_protocol=_intern(application_protocol),
            # `len(packet)` paketi yeniden kurar: bozuk içerikte gerçek boydan farklı çıkıyordu.
            length=_plausible_wire_length(len(packet.original) or len(packet), getattr(packet, "wirelen", None)),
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
        stream: CaptureStream | None = None
        incomplete = False
        apps = AppReader()
        try:
            stream = CaptureStream(self.file_path)
            headers = HeaderReader()
            with RawPcapReader(stream) as reader:
                apply_interface_offsets(reader)
                for raw, metadata in reader:
                    if stream.truncated or (not raw and metadata.wirelen):
                        # Dosya kaydın ortasında bitmiş. Yarım kayıt ağdaki paket değildir: ilk
                        # baytları okunsa bile sayılmaz (tshark da saymaz), ama notta söylenir.
                        self._cut_record = stream.truncated = True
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
                incomplete = not stream.expanded_too_much and (stream.truncated or stream.has_unread_data())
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

        if stream.expanded_too_much:
            self.capture_notes.append(
                f"Sıkıştırılmış dosya boyutunun 100 katından fazlasına ya da boyuna göre aşırı çok kayda açılıyor; "
                f"bellek ve süre tükenmesin diye okuma paket #{packet_count} sonrasında durduruldu. "
                "Bu rapor yalnızca o noktaya kadarki trafiği kapsar."
            )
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
                + (" Yarım kalan son kayıt sayılmadı." if self._cut_record else "")
            )
        elif not packet_count:
            self.capture_notes.append("Kayıtta hiç paket yok; incelenecek trafik bulunamadı.")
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
