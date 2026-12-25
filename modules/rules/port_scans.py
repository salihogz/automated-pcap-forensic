# modules/rules/port_scans.py
"""Port taraması kuralları: SEC-PORT-SCAN-001 ve SEC-SYN-SCAN-001."""
import logging
from collections import defaultdict

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import (
    ConnectionKey,
    connection_key,
    is_initial_syn,
    is_valid_transport_packet,
)
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)


def _is_probable_response_packet(packet: PacketInfo) -> bool:
    """Paketin, bir isteğe verilen YANIT olma olasılığının yüksek olup
    olmadığını kestirir (servis portundan ephemeral porta giden trafik).

    Port taraması, tarayıcının ephemeral kaynak portundan hedefteki
    SERVİS portlarına doğru yapılır. Ters yön (servis portu -> ephemeral
    port) bir taramanın değil, normal bir istemci-sunucu diyaloğunun
    dönüş bacağıdır. `detect_port_scan` yalnızca farklı `dst_port`
    saydığı için bu ayrım yapılmazsa, istemcinin her sorgusuna farklı
    bir ephemeral porttan cevap veren sıradan bir DNS sunucusu
    (53 -> 33615, 53 -> 38777, 53 -> 50922 ...) "onlarca farklı porta
    erişim" olarak okunur ve tamamen temiz bir capture yanlışlıkla
    HIGH severity port taraması bulgusu üretir.

    Kaynak portunu 53'e sabitleyen tarama (`nmap -g 53`) da bu tahmine
    takılır; onu `_refused_sequential_pairs` geri alır.
    """
    src_port = packet.src_port
    dst_port = packet.dst_port
    if src_port is None or dst_port is None:
        return False
    return src_port < config.EPHEMERAL_PORT_MIN <= dst_port


def _refused_sequential_pairs(packets: list[PacketInfo]) -> set[tuple[str | None, str | None]]:
    """Servis portundan geçici portlara gitse de yanıt değil tarama olan UDP çiftleri.

    Hedef portları "ulaşılamadı" diye reddetmiş VE portlar ardışık olmalıdır. Tek başına
    ret yetmez: soranı çoktan kapanmış DNS yanıtları da reddedilir (DET tünel kaydında
    125 kez), ama onların portları rastgeledir.
    """
    threshold = config.PORT_SCAN_PORT_THRESHOLD
    refusals: dict[tuple[str | None, str | None], int] = defaultdict(int)
    for pkt in packets:
        if (pkt.transport_protocol, pkt.icmp_type) in (("ICMP", 3), ("ICMPv6", 1)):
            refusals[pkt.dst_ip, pkt.src_ip] += 1
    suspects = {pair for pair, count in refusals.items() if count >= threshold}
    if not suspects:
        return suspects
    # Portlar zaman dilimi başına toplanır: uzun bir kayıtta rastgele portlar da bütün aralığı
    # doldurur ve ardışık görünür.
    ports: dict[tuple[tuple[str | None, str | None], int], set[int]] = defaultdict(set)
    for pkt in packets:
        pair = (pkt.src_ip, pkt.dst_ip)
        if pkt.transport_protocol == "UDP" and pair in suspects and _is_probable_response_packet(pkt):
            ports[pair, int(pkt.epoch_time // config.PORT_SCAN_TIME_WINDOW_SECONDS)].add(pkt.dst_port or 0)
    return {
        pair for (pair, _slot), seen in ports.items()
        if len(seen) >= threshold and sum(port + 1 in seen or port - 1 in seen for port in seen) * 2 > len(seen)
    }


def _is_traceroute_probe(packet: PacketInfo) -> bool:
    return packet.transport_protocol == "UDP" and (
        config.TRACEROUTE_UDP_FIRST_PORT <= (packet.dst_port or 0) <= config.TRACEROUTE_UDP_LAST_PORT
    )


def _scan_window_for_threshold(
    ip_pair: tuple[str, str],
    packets_for_pair: list[PacketInfo],
    time_window: int,
    port_threshold: int,
    rule_id: str,
    title: str,
    severity: ThreatSeverity,
    description_fmt: str,
    served: set[ConnectionKey],
) -> list[ThreatFinding]:
    """Aynı IP çifti için zaman penceresindeki port kümesini tarar ve bulgu üretir."""
    findings: list[ThreatFinding] = []
    if not packets_for_pair:
        return findings
    # FTP'nin pasif kipi her dosya için yeni bir porta GERÇEK bağlantı açar. Portların
    # yarısından çoğu veri alışverişi yapan bağlantıysa bu bir tarama değildir; açık
    # portlar taramada her zaman azınlıktadır.
    served_ports = {p.dst_port for p in packets_for_pair if connection_key(p) in served}

    # Zaman sırasına göre sırala
    sorted_pkts = sorted(packets_for_pair, key=lambda p: p.epoch_time)
    src_ip, dst_ip = ip_pair

    for left, right, distinct_ports in slide_distinct_windows(
        sorted_pkts, time_window, port_threshold, lambda p: p.dst_port
    ):
        if len(distinct_ports & served_ports) * 2 > len(distinct_ports):
            continue
        window_packets = sorted_pkts[left:right]
        first_seen = window_packets[0].epoch_time
        last_seen = window_packets[-1].epoch_time

        sampled_ports = sorted(distinct_ports)[:10]

        finding = ThreatFinding(
            rule_id=rule_id,
            title=title,
            severity=severity,
            description=description_fmt.format(
                src_ip=src_ip,
                dst_ip=dst_ip,
                count=len(distinct_ports),
                time_window=time_window,
            ),
            evidence={
                "distinct_port_count": len(distinct_ports),
                "time_window_seconds": time_window,
                "first_seen_epoch": first_seen,
                "last_seen_epoch": last_seen,
                "sampled_ports": sampled_ports,
                "total_packets_in_window": len(window_packets),
                "transport_protocols": sorted(
                    {p.transport_protocol for p in window_packets if p.transport_protocol}
                ),
            },
            source=src_ip,
            destination=dst_ip,
            timestamp=first_seen,
        )
        findings.append(finding)

    return findings


def detect_port_scan(ctx: DetectionContext) -> list[ThreatFinding]:
    """Aynı kaynak IP'nin aynı hedefe kısa sürede çok sayıda farklı portla erişimini tespit eder.

    Yalnızca akışı BAŞLATAN tarafın paketleri sayılır. Port numarasına bakan
    `_is_probable_response_packet` tek başına yetmez: NAT ve eski Windows
    istemcileri 32768'in altındaki portları kullanır ve böyle 15 istemciye
    yanıt veren sıradan bir web sunucusu port tarayıcı görünüyordu.
    """
    initiators = ctx.initiators
    logger.info("Port Scan kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    time_window = config.PORT_SCAN_TIME_WINDOW_SECONDS
    port_threshold = config.PORT_SCAN_PORT_THRESHOLD

    # (src_ip, dst_ip) -> list[PacketInfo]
    pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)

    refused_pairs = _refused_sequential_pairs(ctx.packets)
    # Yansıtma saldırısında 8.8.8.8 gibi sunucular kurbanın sahte isteklerdeki rastgele portlarına
    # yanıt verir. Yalnız AMPLIFICATION bulgusuna giren çiftin yanıtları sayılmaz: büyük paketler ve
    # isteği reddeden küçük DNS yanıtları. Saldırıya karışıp kaynak portunu 53 yapan bir tarayıcının
    # küçük yoklamaları görünür kalır.
    reflected = {
        (server, reflection.victim, reflection.service_port)
        for reflection in ctx.reflections for server in reflection.servers
    }

    for pkt in ctx.packets:
        if (
            is_valid_transport_packet(pkt)
            and not (_is_probable_response_packet(pkt) and (pkt.src_ip, pkt.dst_ip) not in refused_pairs)
            and not _is_traceroute_probe(pkt)
            and not (
                reflected and pkt.transport_protocol == "UDP"
                and (pkt.dns_is_response or pkt.length >= config.AMPLIFICATION_SAME_PORT_MIN_BYTES)
                and (pkt.src_ip, pkt.dst_ip, pkt.src_port) in reflected
                and (pkt.src_ip, pkt.dst_ip) not in refused_pairs
            )
            and initiators[connection_key(pkt)] == (pkt.src_ip, pkt.src_port or 0)
        ):
            pair_buckets[(pkt.src_ip, pkt.dst_ip)].append(pkt)  # type: ignore[arg-type]

    for (src_ip, dst_ip), pair_packets in pair_buckets.items():
        unique_ports = {p.dst_port for p in pair_packets if p.dst_port is not None}
        if len(unique_ports) < port_threshold:
            continue

        scan_findings = _scan_window_for_threshold(
            ip_pair=(src_ip, dst_ip),
            packets_for_pair=pair_packets,
            time_window=time_window,
            port_threshold=port_threshold,
            rule_id="SEC-PORT-SCAN-001",
            title="Port Taraması Tespiti (Port Scan)",
            severity=ThreatSeverity.HIGH,
            description_fmt=(
                "{src_ip} adresinden {dst_ip} adresine {time_window} saniye "
                "içinde {count} farklı porta erişim tespiti yapıldı."
            ),
            served=ctx.served_connections,
        )
        findings.extend(scan_findings)

    logger.info("Port Scan kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings


def detect_syn_scan(ctx: DetectionContext) -> list[ThreatFinding]:
    """SYN taraması (Stealth Scan) tespiti yapar."""
    logger.info("SYN Scan kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    time_window = config.SYN_SCAN_TIME_WINDOW_SECONDS
    port_threshold = config.SYN_SCAN_PORT_THRESHOLD

    pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)

    for pkt in ctx.packets:
        if is_valid_transport_packet(pkt) and is_initial_syn(pkt):
            pair_buckets[(pkt.src_ip, pkt.dst_ip)].append(pkt)  # type: ignore[arg-type]

    for (src_ip, dst_ip), pair_packets in pair_buckets.items():
        unique_ports = {p.dst_port for p in pair_packets if p.dst_port is not None}
        if len(unique_ports) < port_threshold:
            continue

        scan_findings = _scan_window_for_threshold(
            ip_pair=(src_ip, dst_ip),
            packets_for_pair=pair_packets,
            time_window=time_window,
            port_threshold=port_threshold,
            rule_id="SEC-SYN-SCAN-001",
            title="SYN Taraması Tespiti (SYN Scan)",
            severity=ThreatSeverity.HIGH,
            description_fmt=(
                "{src_ip} adresinden {dst_ip} adresine {time_window} saniye "
                "içinde {count} farklı porta SYN taraması yapıldığı tespit edildi."
            ),
            served=ctx.served_connections,
        )
        findings.extend(scan_findings)

    logger.info("SYN Scan kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
