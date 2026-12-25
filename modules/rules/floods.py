# modules/rules/floods.py
"""Hacimsel saldırı kuralları: SEC-SYN-FLOOD-001, SEC-ICMP-FLOOD-001 ve SEC-UDP-FLOOD-001."""
import ipaddress
import logging
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterator

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import ConnectionKey, connection_key, is_initial_syn
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_count_windows

logger = logging.getLogger(__name__)

# (ICMP, ICMPv6) mesaj tipleri.
_ECHO_REQUEST_TYPES = (8, 128)
_ECHO_REPLY_TYPES = (0, 129)
# ICMP: ulaşılamadı, kaynak yavaşlat, yönlendirme, süre doldu, bozuk başlık. ICMPv6: 1-4 ve 137.
_ICMP_ERROR_TYPES = frozenset({3, 4, 5, 11, 12, 1, 2, 137})
# En büyük IP paketi (65535 bayt) 1500 baytlık çerçevelerde en çok bu kadar ek parçaya bölünür.
_MAX_EXTRA_FRAGMENTS = 44


def _with_port_spread(
    buckets: dict[tuple[str, int], list[PacketInfo]], threshold: int, reported: set[str]
) -> Iterator[tuple[tuple[str, int | None], list[PacketInfo]]]:
    """Eşiği aşan (hedef, port) kovaları, ardından portu değişen selin hedef başına toplamı.

    `hping3 --rand-source -p ++1` her pakette portu artırır ve hiçbir port tek
    başına eşiğe ulaşmaz. `reported`, çağıranın o ana dek bulgu ürettiği hedeflerdir;
    onlar yinelenmez. Portun kayıt boyunca topladığı sayıya bakmak yetmiyordu: beş porta
    bölünmüş uzun bir selde her port toplamda eşiği aşıyor ama hiçbir pencerede aşmıyordu.
    """
    for key, pkts in buckets.items():
        if len(pkts) >= threshold:
            yield key, pkts
    spread: dict[str, list[PacketInfo]] = defaultdict(list)
    for (dst_ip, _port), pkts in buckets.items():
        if dst_ip not in reported:
            spread[dst_ip] += pkts
    for dst_ip, pkts in spread.items():
        if len(pkts) >= threshold:
            yield (dst_ip, None), pkts


def _count_unanswered_attempts(packets: list[PacketInfo]) -> Counter[str | None]:
    """Kaynak -> ICMP hatası doğurabilecek, karşılık görmemiş deneme sayısı.

    Yanıt alan ya da SYN'siz süren trafik hata doğurmaz. Hepsi sayıldığında
    yoğun çalışan her sunucu, kendisine yapılan BlackNurse selini gizliyordu.
    """
    speakers: dict[object, set[str | None]] = defaultdict(set)
    attempts = []
    for packet in packets:
        if packet.transport_protocol in ("ICMP", "ICMPv6"):
            if packet.icmp_type not in _ICMP_ERROR_TYPES and packet.icmp_type not in _ECHO_REPLY_TYPES:
                attempts.append((packet.src_ip, None))
            continue
        key = connection_key(packet)
        speakers[key].add(packet.src_ip)
        if packet.transport_protocol != "TCP" or is_initial_syn(packet):
            attempts.append((packet.src_ip, key))
    return Counter(source for source, key in attempts if key is None or len(speakers[key]) == 1)


def _drop_ping_fragments(packets: list[PacketInfo]) -> list[PacketInfo]:
    """Büyük bir ping'in ilk olmayan parçalarını atar; `ping -s 65000` tek ileti sayılır.

    Parçaların ICMP tipi yoktur. Başlarının açıklayabileceğinden çoksalar parça
    selidir ve sayılmaya devam ederler.
    """
    messages = [p for p in packets if p.icmp_type is not None]
    explained = len(packets) - len(messages) <= len(messages) * _MAX_EXTRA_FRAGMENTS
    return messages if explained else packets


def _explained_connections(ctx: DetectionContext) -> set[ConnectionKey]:
    """SYN'i selden başka bir nedeni olabilecek bağlantılar.

    Yük dengeleyici sunucuyu SYN, SYN-ACK, RST ile yoklar; 9 saniyede 600 yoklama HIGH sayılıyordu.
    Yalnız istemci yönü yakalanmış kalabalık bir web sunucusunda ise yanıt hiç görünmez. İkisini de
    saldırgan taklit edebilir (gerçek adresli bir selde de çekirdek SYN-ACK'e RST döner); bu yüzden
    yalnız önem düşer. Yanıtsız ya da yalnız ACK'le sürdürülen bağlantı burada yoktur.
    """
    speakers = {packet.src_ip for packet in ctx.packets if packet.transport_protocol == "TCP"}
    explained = {
        flow.key for flow in ctx.flows
        if flow.protocol == "TCP" and flow.established and not flow.received_packets and flow.sent_packets >= 3
        and flow.dst_ip not in speakers
    }
    answered: dict[ConnectionKey, str | None] = {}  # SYN-ACK alan istemci
    for packet in ctx.packets:
        if packet.transport_protocol != "TCP" or not (flags := packet.tcp_flags):
            continue
        if "S" in flags and "A" in flags:
            answered[connection_key(packet)] = packet.dst_ip
        elif "R" in flags and answered.get(key := connection_key(packet)) == packet.src_ip:
            explained.add(key)
    return explained


_EXPLAINED = (
    " Bağlantıların çoğu yanıtlanıp hemen kapatılmış ya da sunucunun yanıtları kayda hiç girmemiş; yük "
    "dengeleyicinin sağlık denetimi ve tek yönlü yakalanmış yoğun trafik de böyle görünür."
)


def detect_syn_flood(ctx: DetectionContext) -> list[ThreatFinding]:
    """Tek bir hedef servise yönelen hacimsel SYN yoğunluğunu tespit eder.

    `detect_syn_scan` çok sayıda farklı porta bakar, `detect_failed_tcp_connections` yalnız
    yanıtsız SYN'leri sayar; ayakta kalıp SYN-ACK veren sunucuya yapılan flood ikisinde de
    görünmez. İstemcinin sürdürdüğü bağlantılar (`served_connections`) sayılmaz: yoğun ama
    sağlıklı bir web sunucusu flood altında görünüyordu.

    Açıklanabilen bağlantılar düşülünce eşiğin altında kalan yoğunluk LOW'dur
    (bkz. `_explained_connections`).

    HEDEFE göre gruplanır: flood'da kaynak IP'ler çoğu zaman sahtedir, kaynağa göre gruplamak
    saldırıyı binlerce tek paketlik kovaya bölerdi.
    """
    logger.info("SYN Flood kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    time_window = config.SYN_FLOOD_TIME_WINDOW_SECONDS
    threshold = config.SYN_FLOOD_PACKET_THRESHOLD

    reported: set[str] = set()
    explained: set[ConnectionKey] | None = None
    # (dst_ip, dst_port) -> saf SYN paketleri
    target_buckets: dict[tuple[str, int], list[PacketInfo]] = defaultdict(list)

    for pkt in ctx.packets:
        if (
            is_initial_syn(pkt)
            and pkt.dst_ip
            and pkt.dst_port
            and pkt.epoch_time > 0
            and connection_key(pkt) not in ctx.served_connections
        ):
            target_buckets[(pkt.dst_ip, pkt.dst_port)].append(pkt)

    for (dst_ip, dst_port), syn_pkts in _with_port_spread(target_buckets, threshold, reported):
        sorted_pkts = sorted(syn_pkts, key=lambda p: p.epoch_time)

        for left, right in slide_count_windows(sorted_pkts, time_window, threshold):
            window_pkts = sorted_pkts[left:right]
            count = len(window_pkts)
            sources = {p.src_ip for p in window_pkts if p.src_ip}
            ports = {p.dst_port for p in window_pkts}
            # Az kaynaklı ve porta birkaç SYN düşen yayılım port taramasıdır, onu tarama kuralları
            # bildirir. Birkaç porta yığılan sel ise tek kaynaktan da gelse seldir.
            if (
                dst_port is None and len(sources) < config.SPOOFED_FLOOD_MIN_SOURCES
                and count <= len(ports) * config.SYN_SCAN_MAX_PROBES_PER_PORT
            ):
                continue
            first_seen = window_pkts[0].epoch_time
            last_seen = window_pkts[-1].epoch_time
            where = f"{dst_ip}:{dst_port} hedefine" if dst_port else f"{dst_ip} adresinin farklı portlarına"

            # Tek kaynaklı bir flood'da o kaynağı adlandırmak analiste
            # doğrudan bir pivot noktası verir; çok kaynaklıda "VARIOUS"
            # yazmak, uydurma bir tekil kaynak göstermekten dürüsttür.
            source = next(iter(sources)) if len(sources) == 1 else "VARIOUS"

            reported.add(dst_ip)
            is_explained = False
            if count < threshold * config.SYN_FLOOD_EXPLAINED_FACTOR:
                if explained is None:
                    explained = _explained_connections(ctx)
                # Bağlantı başına tek SYN düşülür: aynı bağlantıyı yineleyen sel açıklanmış sayılmaz.
                is_explained = count - len({connection_key(p) for p in window_pkts} & explained) < threshold
            findings.append(
                ThreatFinding(
                    rule_id="SEC-SYN-FLOOD-001",
                    title="TCP SYN Flood Saldırısı Tespiti",
                    severity=ThreatSeverity.LOW if is_explained else ThreatSeverity.HIGH,
                    description=(
                        f"{where} {time_window} saniye içinde "
                        f"{count} adet TCP SYN paketi gönderildi "
                        f"({len(sources)} farklı kaynak IP)." + (_EXPLAINED if is_explained else "")
                    ),
                    evidence={
                        "packet_count": count,
                        "distinct_source_count": len(sources),
                        **({"target_port": dst_port} if dst_port else {"distinct_port_count": len(ports)}),
                        "time_window_seconds": time_window,
                        "first_seen_epoch": first_seen,
                        "last_seen_epoch": last_seen,
                        "sampled_sources": sorted(sources)[:10],
                    },
                    source=source,
                    destination=dst_ip,
                    timestamp=first_seen,
                )
            )

    logger.info("SYN Flood kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings


def _collect_icmp_candidates(ctx: DetectionContext, threshold: int) -> list[tuple[str, str, list[PacketInfo]]]:
    """(kaynak, hedef, sayılacak ICMP paketleri); eşiği ancak birlikte aşan kaynaklar "VARIOUS" olur."""
    pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)
    # Yalnız gerekirse bir kez hesaplanır.
    sent_counts: Counter[str | None] | None = None

    for pkt in ctx.packets:
        if (
            pkt.transport_protocol in ("ICMP", "ICMPv6")
            and pkt.src_ip
            and pkt.dst_ip
            and pkt.epoch_time
            and pkt.epoch_time > 0
        ):
            pair_buckets[(pkt.src_ip, pkt.dst_ip)].append(pkt)

    # Hedef başına toplam: kaynak her pakette değişiyorsa (hping3 --rand-source, smurf)
    # hiçbir çift eşiğe ulaşmaz.
    received_counts = Counter({})
    for (_src, dst_ip), pkts in pair_buckets.items():
        received_counts[dst_ip] += len(pkts)
    spread: dict[str, list[PacketInfo]] = defaultdict(list)
    candidates: list[tuple[str, str, list[PacketInfo]]] = []

    for (src_ip, dst_ip), pair_pkts in pair_buckets.items():
        if received_counts[dst_ip] < threshold:
            continue
        replies = sum(p.icmp_type in _ECHO_REPLY_TYPES for p in pair_pkts)
        requests = sum(
            p.icmp_type in _ECHO_REQUEST_TYPES
            for p in pair_buckets.get((dst_ip, src_ip), [])
        )
        icmp_pkts = (
            [p for p in pair_pkts if p.icmp_type not in _ECHO_REPLY_TYPES]
            if replies and requests >= replies
            else pair_pkts
        )
        icmp_pkts = _drop_ping_fragments(icmp_pkts)
        errors = sum(p.icmp_type in _ICMP_ERROR_TYPES for p in icmp_pkts)
        if errors:
            if sent_counts is None:
                sent_counts = _count_unanswered_attempts(ctx.packets)
            if sent_counts[dst_ip] >= errors:
                icmp_pkts = [p for p in icmp_pkts if p.icmp_type not in _ICMP_ERROR_TYPES]

        if len(icmp_pkts) >= threshold:
            candidates.append((src_ip, dst_ip, icmp_pkts))
        else:
            spread[dst_ip] += icmp_pkts

    return candidates + [("VARIOUS", dst_ip, pkts) for dst_ip, pkts in spread.items() if len(pkts) >= threshold]


def detect_icmp_flood(ctx: DetectionContext) -> list[ThreatFinding]:
    """ICMP ve ICMPv6 Flood DoS/DDoS saldırılarını tespit eder.

    Kurbanın echo YANITLARI sayılmaz: 100 ping'e 100 yanıt dönen hedef de
    saldırgan olarak raporlanıyordu. Karşılığında istek bulunmayan yanıtlar
    (yansıtmalı/smurf saldırısı) sayılmaya devam eder.

    Hata mesajlarında (ulaşılamadı, süre doldu) aynı ölçü geçerlidir: ağ geçidi,
    durmadan ölü adres arayan bir makineye yüzlerce "ulaşılamadı" döner ve saldırgan
    sanılırdı. Hedef onları doğuracak kadar paket göndermediyse sayılırlar; hata
    mesajıyla yapılan flood (BlackNurse) böyle görünür.
    """
    logger.info("ICMP Flood kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    time_window = config.ICMP_FLOOD_TIME_WINDOW_SECONDS
    threshold = config.ICMP_FLOOD_PACKET_THRESHOLD

    for src_ip, dst_ip, icmp_pkts in _collect_icmp_candidates(ctx, threshold):
        sorted_pkts = sorted(icmp_pkts, key=lambda p: p.epoch_time)

        for left, right in slide_count_windows(sorted_pkts, time_window, threshold):
            window_pkts = sorted_pkts[left:right]
            count = len(window_pkts)
            sources = {p.src_ip for p in window_pkts}
            if src_ip == "VARIOUS" and len(sources) < config.SPOOFED_FLOOD_MIN_SOURCES:
                continue
            sender = f"{len(sources)} farklı kaynaktan" if src_ip == "VARIOUS" else f"{src_ip} adresinden"
            first_seen = window_pkts[0].epoch_time
            last_seen = window_pkts[-1].epoch_time

            finding = ThreatFinding(
                rule_id="SEC-ICMP-FLOOD-001",
                title="ICMP Flood Saldırısı Tespiti",
                severity=ThreatSeverity.HIGH,
                description=(
                    f"{sender} {dst_ip} adresine {time_window} saniye "
                    f"içinde {count} adet ICMP paketi gönderildi."
                ),
                evidence={
                    "packet_count": count,
                    "distinct_source_count": len(sources),
                    "time_window_seconds": time_window,
                    "first_seen_epoch": first_seen,
                    "last_seen_epoch": last_seen,
                },
                source=src_ip,
                destination=dst_ip,
                timestamp=first_seen,
            )
            findings.append(finding)

    logger.info("ICMP Flood kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings


def _is_group_address(ip: str) -> bool:
    """Multicast ya da genel yayın adresi mi? Bunlar tasarım gereği yanıtsızdır (IPTV, mDNS)."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.is_multicast or ip == "255.255.255.255"


def _is_one_way_service(packets: list[PacketInfo]) -> bool:
    """Yanıtsız olması olağan bir akış mı: tek medya akışı ya da kayıt toplama portları?"""
    if len(packets) >= config.UDP_ONE_WAY_PACKET_LIMIT:
        return False
    ports = {p.dst_port for p in packets}
    if ports <= set(config.UDP_ONE_WAY_PORTS):
        return True
    return None not in ports and len({connection_key(p) for p in packets}) == 1


def detect_udp_flood(ctx: DetectionContext) -> list[ThreatFinding]:
    """Tek bir hedefe yönelen, yanıtsız kalan yoğun UDP trafiğini tespit eder.

    CTU-13 senaryo 4'te bir bot, hedefini dakikalarca UDP'ye boğdu ve hiçbir
    kural bunu görmedi: diğer flood kuralları SYN ve ICMP'ye bakar.

    HEDEFE göre gruplanır, porta göre değil: kaynak IP'ler sahte olabilir,
    saldırgan portu her pakette değiştirebilir ve büyük paketlerin ilk olmayan
    IP parçalarında port hiç yoktur (o kayıtta paketlerin yarısı).

    MEDIUM önem bilinçlidir: tek yönlü medya akışı (IP kamera), log toplama ya
    da trafiğin yalnızca bir yönünü gören bir kayıt da aynı izi bırakabilir.
    Bunların bilinen biçimleri (tek akış, yalnız toplama portları) LOW kalır.

    Yanıt oranı kaynak başına ölçülür. Pencerenin toplamına bakılınca, hedefin
    başka bir istemciyle sıradan konuşması aynı andaki seli gizliyordu.
    """
    logger.info("UDP Flood kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    time_window = config.UDP_FLOOD_TIME_WINDOW_SECONDS
    threshold = config.UDP_FLOOD_PACKET_THRESHOLD

    received: dict[str, list[PacketInfo]] = defaultdict(list)
    for pkt in ctx.packets:
        if pkt.transport_protocol == "UDP" and pkt.src_ip and pkt.dst_ip and pkt.epoch_time > 0:
            received[pkt.dst_ip].append(pkt)

    targets = {
        ip: sorted(pkts, key=lambda p: p.epoch_time)
        for ip, pkts in received.items()
        if len(pkts) >= threshold and not _is_group_address(ip)
    }
    # Hedefin gönderdikleri: (zaman, alıcı), zamana göre sıralı.
    sent: dict[str, list[tuple[float, str]]] = defaultdict(list)
    if targets:
        for ip, pkts in received.items():
            for pkt in pkts:
                if pkt.src_ip in targets:
                    sent[pkt.src_ip].append((pkt.epoch_time, ip))
        for entries in sent.values():
            entries.sort()

    for dst_ip, sorted_pkts in targets.items():
        for left, right in slide_count_windows(sorted_pkts, time_window, threshold):
            window_pkts = sorted_pkts[left:right]
            first_seen = window_pkts[0].epoch_time
            last_seen = window_pkts[-1].epoch_time

            replies = sent.get(dst_ip, [])
            start = bisect_left(replies, first_seen, key=lambda reply: reply[0])
            end = bisect_right(replies, last_seen, key=lambda reply: reply[0])
            reply_counts = Counter(receiver for _time, receiver in replies[start:end])
            packet_counts = Counter(p.src_ip for p in window_pkts)
            sources = {
                ip for ip, packets in packet_counts.items()
                if ip and reply_counts[ip] <= packets * config.UDP_FLOOD_MAX_REPLY_RATIO
            }
            window_pkts = [p for p in window_pkts if p.src_ip in sources]
            count = len(window_pkts)
            if count < threshold:
                continue
            first_seen, last_seen = window_pkts[0].epoch_time, window_pkts[-1].epoch_time
            reply_count = sum(reply_counts[ip] for ip in sources)

            findings.append(
                ThreatFinding(
                    rule_id="SEC-UDP-FLOOD-001",
                    title="UDP Flood Saldırısı Tespiti",
                    severity=ThreatSeverity.LOW if _is_one_way_service(window_pkts) else ThreatSeverity.MEDIUM,
                    description=(
                        f"{dst_ip} adresine {time_window} saniye içinde {count} adet UDP paketi "
                        f"gönderildi ({len(sources)} farklı kaynak IP), hedef {reply_count} yanıt verdi."
                    ),
                    evidence={
                        "packet_count": count,
                        "total_bytes": sum(p.length for p in window_pkts),
                        "reply_count": reply_count,
                        "distinct_source_count": len(sources),
                        "time_window_seconds": time_window,
                        "first_seen_epoch": first_seen,
                        "last_seen_epoch": last_seen,
                        "sampled_target_ports": sorted({p.dst_port for p in window_pkts if p.dst_port})[:10],
                        "sampled_sources": sorted(sources)[:10],
                    },
                    source=next(iter(sources)) if len(sources) == 1 else "VARIOUS",
                    destination=dst_ip,
                    timestamp=first_seen,
                )
            )

    logger.info("UDP Flood kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
