"""
modules/statistics.py

Parser'dan gelen paket akışını TEK GEÇİŞTE (single-pass) işleyerek
genel ağ trafiği istatistikleri üretir. Bu modül tehdit analizi
yapmaz; sadece sayar, gruplar ve özetler.

Performans notu:
Büyük pcap dosyalarında (milyonlarca paket) veriyi N kez dolaşmak
kabul edilemez maliyetli olduğundan, tüm sayaçlar tek bir for
döngüsü içinde birlikte güncellenir. Karmaşıklık O(N)'dir.

Veri kalitesi notu:
Parser, hatalı/okunamayan timestamp'lere sahip paketleri epoch_time=0.0
(1 Ocak 1970) olarak işaretleyip listede tutar (bkz. parser.py,
_parse_single_packet). epoch_time <= 0 olan paketler total_packets/
total_bytes sayımına dahil edilir, ancak first/last time, capture_duration
ve timeline hesaplarına dahil EDİLMEZ. Aksi halde tek bir bozuk paket,
capture süresini 50+ yıla sıçratıp tüm zaman bazlı istatistikleri
anlamsız hale getirir. Negatif epoch_time teorik olarak mümkün değildir
ama <= 0 kontrolü ile aynı guard'ın altında ele alınır.

Tip notu:
Counter, yalnızca bu modül İÇİNDE hesaplama aracı olarak kullanılır.
GeneralStatistics'e aktarılırken tüm Counter'lar dict()'e çevrilir.
Aksi halde dataclasses.asdict() (models.py -> to_dict()), Counter'ı
key-value çifti yerine "sayılacak eleman listesi" olarak yeniden inşa
etmeye çalışır ve raporlama verisini sessizce bozar.
"""

from __future__ import annotations

import heapq
from collections import Counter
from collections.abc import Iterable

import config
from modules.app_layer.http import HttpMessage
from modules.app_layer.http_streams import split_messages
from modules.app_layer.reader import TlsHandshake
from modules.models import GeneralStatistics, PacketInfo, TlsSite


def build_general_statistics(packets: Iterable[PacketInfo]) -> GeneralStatistics:
    """
    Tüm genel istatistiklerin üretildiği ana giriş noktası.

    Iterable kabul eder (List değil) çünkü parser ileride streaming
    (generator/yield) mimarisine geçerse bu fonksiyonun değişmesine
    gerek kalmaz.
    """
    total_packets = 0
    total_bytes = 0
    first_time: float | None = None
    last_time: float | None = None
    timeline_reference_time: float | None = None

    protocol_counter: Counter[str] = Counter()
    network_counter: Counter[str] = Counter()
    transport_counter: Counter[str] = Counter()
    application_counter: Counter[str] = Counter()

    bandwidth_counter: Counter[str] = Counter()
    src_ip_counter: Counter[str] = Counter()
    dst_ip_counter: Counter[str] = Counter()

    tcp_port_counter: Counter[int] = Counter()
    udp_port_counter: Counter[int] = Counter()

    timeline_counter: Counter[float] = Counter()

    # IP -> (hostname -> görülme sayısı). Aynı IP farklı capture anlarında
    # birden fazla hostname'e cevap vermiş olabilir (CDN/shared hosting);
    # rapor için IP başına en sık görülen tek hostname seçilir.
    ip_hostname_counters: dict[str, Counter[str]] = {}

    partly_read_requests = 0
    tls_sites: dict[tuple[str | None, str | None], _TlsSiteCount] = {}

    for packet in packets:
        total_packets += 1
        total_bytes += packet.length

        # Parser'ın bozuk timestamp sentinel'i (bkz. modül docstring'i,
        # "Veri kalitesi notu").
        is_invalid_time = packet.epoch_time <= 0

        # --- Zaman sınırları ---
        if not is_invalid_time:
            if first_time is None or packet.epoch_time < first_time:
                first_time = packet.epoch_time
            if last_time is None or packet.epoch_time > last_time:
                last_time = packet.epoch_time

        # --- Dağılımlar ---
        # Birleşik dağılım, her paketi TAM OLARAK BİR KEZ sayar (toplamı
        # total_packets'e eşittir) ve paketi bilinen EN ÜST katmanın adıyla
        # etiketler. Zincire `network_protocol` de dahildir: o olmadan, taşıma
        # katmanı bulunmayan paketler "UNKNOWN" kovasına düşüyordu. Bunun en
        # görünür kurbanı ARP'tı -- parser ARP'ı ağ katmanında DOĞRU tespit
        # ettiği halde, birleşik dağılımda (yani rapordaki protokol
        # grafiğinde) "UNKNOWN" olarak görünüyordu. ARP gerçek bir LAN
        # capture'ında en yaygın protokollerden biridir; aynı şey tanınmayan
        # taşıma protokolleri (GRE, ESP, AH ...) için de geçerliydi.
        protocol_counter[
            packet.application_protocol
            or packet.transport_protocol
            or packet.network_protocol
            or "UNKNOWN"
        ] += 1
        network_counter[packet.network_protocol or "UNKNOWN"] += 1
        transport_counter[packet.transport_protocol or "UNKNOWN"] += 1
        application_counter[packet.application_protocol or "UNKNOWN"] += 1

        # --- Bandwidth (byte bazlı) ---
        if packet.src_ip is not None:
            bandwidth_counter[packet.src_ip] += packet.length
        if packet.dst_ip is not None:
            bandwidth_counter[packet.dst_ip] += packet.length

        # --- Paket sayısı bazlı IP istatistikleri ---
        if packet.src_ip is not None:
            src_ip_counter[packet.src_ip] += 1
        if packet.dst_ip is not None:
            dst_ip_counter[packet.dst_ip] += 1

        # --- Portlar: hem kaynak hem hedef sayılır ---
        if packet.transport_protocol == "TCP":
            _increment_port(tcp_port_counter, packet.src_port)
            _increment_port(tcp_port_counter, packet.dst_port)
        elif packet.transport_protocol == "UDP":
            _increment_port(udp_port_counter, packet.src_port)
            _increment_port(udp_port_counter, packet.dst_port)

        if isinstance(packet.app, HttpMessage):
            partly_read_requests += sum(message.body_cut for message in split_messages(packet.app))
        elif isinstance(packet.app, TlsHandshake) and (hello := packet.app.client_hello) is not None:
            site = (hello.sni.lower().rstrip(".") if hello.sni else None, hello.ja4)
            tls_sites.setdefault(site, _TlsSiteCount()).add(packet)

        # --- DNS tabanlı IP -> hostname eşlemesi ---
        for ip, hostname in packet.dns_answers:
            ip_hostname_counters.setdefault(ip, Counter())[hostname] += 1

        # --- Timeline ---
        # PCAP dosyaları kronolojik yazıldığı için görülen ilk GEÇERLİ
        # zamanlı paket, referans (t=0) olarak kabul edilir.
        if not is_invalid_time:
            if timeline_reference_time is None:
                timeline_reference_time = packet.epoch_time

            offset = packet.epoch_time - timeline_reference_time
            bucket_index = int(offset // config.TIMELINE_BUCKET_SECONDS)
            bucket_time = timeline_reference_time + (bucket_index * config.TIMELINE_BUCKET_SECONDS)
            timeline_counter[bucket_time] += 1

    if total_packets == 0:
        return _empty_statistics()

    has_valid_time_data = first_time is not None and last_time is not None

    ip_hostname_map = {
        ip: hostname_counter.most_common(1)[0][0]
        for ip, hostname_counter in ip_hostname_counters.items()
    }

    return GeneralStatistics(
        total_packets=total_packets,
        total_bytes=total_bytes,
        first_packet_time=first_time,
        last_packet_time=last_time,
        capture_duration=round(last_time - first_time, 6) if has_valid_time_data else 0.0,
        # dict()'e çevriliyor; gerekçe: GeneralStatistics docstring'i.
        protocol_distribution=dict(protocol_counter),
        network_protocol_distribution=dict(network_counter),
        transport_protocol_distribution=dict(transport_counter),
        application_protocol_distribution=dict(application_counter),
        top_bandwidth_hosts=bandwidth_counter.most_common(config.TOP_N_TALKERS),
        top_source_ips=src_ip_counter.most_common(config.TOP_N_IPS),
        top_destination_ips=dst_ip_counter.most_common(config.TOP_N_IPS),
        top_tcp_ports=tcp_port_counter.most_common(config.TOP_N_PORTS),
        top_udp_ports=udp_port_counter.most_common(config.TOP_N_PORTS),
        timeline=dict(sorted(timeline_counter.items())),
        ip_hostname_map=ip_hostname_map,
        partly_read_requests=partly_read_requests,
        tls_sites=_largest_sites(tls_sites),
        tls_site_count=len(tls_sites),
    )


class _TlsSiteCount:
    """Tek bir (ad, parmak izi) için bağlantı sayısı ve görülen uçlar."""

    __slots__ = ("clients", "connections", "servers")

    def __init__(self) -> None:
        self.connections = 0
        self.clients: set[str | None] = set()
        self.servers: set[str | None] = set()

    def add(self, packet: PacketInfo) -> None:
        self.connections += 1
        self.clients.add(packet.src_ip)
        self.servers.add(packet.dst_ip)


def _largest_sites(counts: dict[tuple[str | None, str | None], _TlsSiteCount]) -> list[TlsSite]:
    """En çok bağlanılan adlar; eşitlikte kayıttaki sıra korunur."""
    largest = heapq.nlargest(config.TOP_N_TLS_SITES, counts.items(), key=lambda item: item[1].connections)
    return [
        TlsSite(name, ja4, count.connections, len(count.clients), len(count.servers))
        for (name, ja4), count in largest
    ]


def _increment_port(counter: Counter[int], port: int | None) -> None:
    """Port None değilse sayaca ekler.

    None, paketin taşıma katmanında port kavramının bulunmadığı anlamına
    gelir (ör. ICMP) ya da portun okunamadığını gösterir; sayaca 0 gibi
    uydurma bir değerle girmesi "en çok kullanılan port" listesini bozardı.
    """
    if port is not None:
        counter[port] += 1


def _empty_statistics() -> GeneralStatistics:
    """Boş paket akışı için güvenli varsayılan değerler."""
    return GeneralStatistics(
        total_packets=0,
        total_bytes=0,
        first_packet_time=None,
        last_packet_time=None,
        capture_duration=0.0,
        protocol_distribution={},
        network_protocol_distribution={},
        transport_protocol_distribution={},
        application_protocol_distribution={},
        top_bandwidth_hosts=[],
        top_source_ips=[],
        top_destination_ips=[],
        top_tcp_ports=[],
        top_udp_ports=[],
        timeline={},
        ip_hostname_map={},
    )
