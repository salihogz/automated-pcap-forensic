# modules/rules/floods.py
"""Hacimsel saldırı kuralları: SEC-SYN-FLOOD-001, SEC-ICMP-FLOOD-001 ve SEC-UDP-FLOOD-001."""
import ipaddress
import logging
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import (
    is_initial_syn,
)
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_count_windows

logger = logging.getLogger(__name__)

# (ICMP, ICMPv6) mesaj tipleri.
_ECHO_REQUEST_TYPES = (8, 128)
_ECHO_REPLY_TYPES = (0, 129)
# ICMP: ulaşılamadı, kaynak yavaşlat, yönlendirme, süre doldu, bozuk başlık. ICMPv6: 1-4 ve 137.
_ICMP_ERROR_TYPES = frozenset({3, 4, 5, 11, 12, 1, 2, 137})


def detect_syn_flood(ctx: DetectionContext) -> list[ThreatFinding]:
    """Tek bir hedef servise yönelen hacimsel SYN yoğunluğunu tespit eder.

    NEDEN AYRI BİR KURAL: Mevcut kuralların hiçbiri bu senaryoyu görmüyordu.
    `detect_syn_scan` tek kaynaktan ÇOK SAYIDA FARKLI PORTA bakar; flood
    ise TEK PORTA yığılır, dolayısıyla o kuralın eşiğini hiç zorlamaz.
    `detect_failed_tcp_connections` ise yalnızca YANITSIZ SYN'leri sayar;
    hedef SYN-ACK ile cevap veriyorsa (yani sunucu ayaktayken yapılan
    sıradan bir flood) hiçbir SYN "başarısız" görünmez. Sonuç, saniyede
    yüzlerce SYN alan bir servisin raporda hiç yer almamasıydı.

    HEDEFE göre gruplanır (kaynağa değil): flood'larda kaynak IP'ler
    genellikle sahtedir (spoofed) ve her paket farklı bir kaynaktan
    geliyormuş gibi görünür; kaynağa göre gruplamak saldırıyı binlerce
    tek paketlik kovaya bölerek görünmez kılardı.
    """
    logger.info("SYN Flood kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    time_window = config.SYN_FLOOD_TIME_WINDOW_SECONDS
    threshold = config.SYN_FLOOD_PACKET_THRESHOLD

    # (dst_ip, dst_port) -> saf SYN paketleri
    target_buckets: dict[tuple[str, int], list[PacketInfo]] = defaultdict(list)

    for pkt in ctx.packets:
        if (
            is_initial_syn(pkt)
            and pkt.dst_ip
            and pkt.dst_port
            and pkt.epoch_time > 0
        ):
            target_buckets[(pkt.dst_ip, pkt.dst_port)].append(pkt)

    for (dst_ip, dst_port), syn_pkts in target_buckets.items():
        if len(syn_pkts) < threshold:
            continue

        sorted_pkts = sorted(syn_pkts, key=lambda p: p.epoch_time)

        for left, right in slide_count_windows(sorted_pkts, time_window, threshold):
            window_pkts = sorted_pkts[left:right]
            count = len(window_pkts)
            sources = {p.src_ip for p in window_pkts if p.src_ip}
            first_seen = window_pkts[0].epoch_time
            last_seen = window_pkts[-1].epoch_time

            # Tek kaynaklı bir flood'da o kaynağı adlandırmak analiste
            # doğrudan bir pivot noktası verir; çok kaynaklıda "VARIOUS"
            # yazmak, uydurma bir tekil kaynak göstermekten dürüsttür.
            source = next(iter(sources)) if len(sources) == 1 else "VARIOUS"

            findings.append(
                ThreatFinding(
                    rule_id="SEC-SYN-FLOOD-001",
                    title="TCP SYN Flood Saldırısı Tespiti",
                    severity=ThreatSeverity.HIGH,
                    description=(
                        f"{dst_ip}:{dst_port} hedefine {time_window} saniye içinde "
                        f"{count} adet TCP SYN paketi gönderildi "
                        f"({len(sources)} farklı kaynak IP)."
                    ),
                    evidence={
                        "packet_count": count,
                        "distinct_source_count": len(sources),
                        "target_port": dst_port,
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

    pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)
    # Kaynak -> gönderdiği, hata mesajı doğurabilecek paket sayısı; yalnız gerekirse bir kez hesaplanır.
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

    for (src_ip, dst_ip), pair_pkts in pair_buckets.items():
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
        if len(icmp_pkts) < threshold:
            continue
        errors = sum(p.icmp_type in _ICMP_ERROR_TYPES for p in icmp_pkts)
        if errors:
            if sent_counts is None:
                sent_counts = Counter(
                    p.src_ip for p in ctx.packets
                    if p.icmp_type not in _ICMP_ERROR_TYPES and p.icmp_type not in _ECHO_REPLY_TYPES
                )
            if sent_counts[dst_ip] >= errors:
                icmp_pkts = [p for p in icmp_pkts if p.icmp_type not in _ICMP_ERROR_TYPES]

        sorted_pkts = sorted(icmp_pkts, key=lambda p: p.epoch_time)

        for left, right in slide_count_windows(sorted_pkts, time_window, threshold):
            window_pkts = sorted_pkts[left:right]
            count = len(window_pkts)
            first_seen = window_pkts[0].epoch_time
            last_seen = window_pkts[-1].epoch_time

            finding = ThreatFinding(
                rule_id="SEC-ICMP-FLOOD-001",
                title="ICMP Flood Saldırısı Tespiti",
                severity=ThreatSeverity.HIGH,
                description=(
                    f"{src_ip} adresinden {dst_ip} adresine {time_window} saniye "
                    f"içinde {count} adet ICMP paketi gönderildi."
                ),
                evidence={
                    "packet_count": count,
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


def detect_udp_flood(ctx: DetectionContext) -> list[ThreatFinding]:
    """Tek bir hedefe yönelen, yanıtsız kalan yoğun UDP trafiğini tespit eder.

    CTU-13 senaryo 4'te bir bot, hedefini dakikalarca UDP'ye boğdu ve hiçbir
    kural bunu görmedi: diğer flood kuralları SYN ve ICMP'ye bakar.

    HEDEFE göre gruplanır, porta göre değil: kaynak IP'ler sahte olabilir,
    saldırgan portu her pakette değiştirebilir ve büyük paketlerin ilk olmayan
    IP parçalarında port hiç yoktur (o kayıtta paketlerin yarısı).

    MEDIUM önem bilinçlidir: tek yönlü medya akışı (IP kamera), log toplama ya
    da trafiğin yalnızca bir yönünü gören bir kayıt da aynı izi bırakabilir.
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
            count = len(window_pkts)
            sources = {p.src_ip for p in window_pkts if p.src_ip}
            first_seen = window_pkts[0].epoch_time
            last_seen = window_pkts[-1].epoch_time

            replies = sent.get(dst_ip, [])
            start = bisect_left(replies, first_seen, key=lambda reply: reply[0])
            end = bisect_right(replies, last_seen, key=lambda reply: reply[0])
            reply_count = sum(receiver in sources for _time, receiver in replies[start:end])
            if reply_count > count * config.UDP_FLOOD_MAX_REPLY_RATIO:
                continue

            findings.append(
                ThreatFinding(
                    rule_id="SEC-UDP-FLOOD-001",
                    title="UDP Flood Saldırısı Tespiti",
                    severity=ThreatSeverity.MEDIUM,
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
