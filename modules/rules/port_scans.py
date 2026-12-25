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

_FIRST_USER_PORT = 1024


def _is_probable_response_packet(packet: PacketInfo) -> bool:
    """Paket büyük olasılıkla bir isteğe verilen YANIT mı (servis portundan geçici porta)?

    `detect_port_scan` farklı `dst_port` sayar. Ayrım yapılmasa her sorguyu başka bir geçici
    porta yanıtlayan sıradan bir DNS sunucusu (53 -> 33615, 53 -> 38777 ...) HIGH önemde port
    taraması görünürdü.

    Birçok çözücü ve eski istemci geçici portları 1024'ten başlatır. Yalnız yanıtların yakalandığı
    kayıtta 8.8.8.8 bu yüzden HIGH önemde tarayıcı görünüyordu; içeriği ya da bayrağı yanıt olduğunu
    gösteren paket orada da yanıt sayılır.

    Kaynak portunu 53'e sabitleyen tarama (`nmap -g 53`) da bu tahmine takılır; onu
    `_refused_sequential_pairs` ve `_find_unsolicited` geri alır.
    """
    src_port = packet.src_port
    dst_port = packet.dst_port
    if src_port is None or dst_port is None:
        return False
    if src_port < config.EPHEMERAL_PORT_MIN <= dst_port:
        return True
    return src_port < _FIRST_USER_PORT <= dst_port and (
        packet.dns_is_response or ("A" in (packet.tcp_flags or "") and "S" not in (packet.tcp_flags or ""))
    )


def _are_mostly_sequential(ports: set[int]) -> bool:
    return sum(port + 1 in ports or port - 1 in ports for port in ports) * 2 > len(ports)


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
        if len(seen) >= threshold and _are_mostly_sequential(seen)
    }


def _collect_traced(packets: list[PacketInfo]) -> set[str | None]:
    """Yoldaki bir yönlendiriciden "süre doldu" yanıtı almış adresler: gerçekten traceroute çalıştıranlar."""
    return {
        packet.dst_ip for packet in packets
        if (packet.transport_protocol, packet.icmp_type) in (("ICMP", 11), ("ICMPv6", 3))
    }


def _is_traceroute_probe(packet: PacketInfo) -> bool:
    return packet.transport_protocol == "UDP" and (
        config.TRACEROUTE_UDP_FIRST_PORT <= (packet.dst_port or 0) <= config.TRACEROUTE_UDP_LAST_PORT
    )


_UNSOLICITED = (
    "{src_ip} adresi, hepsi aynı servis portundan olmak üzere {dst_ip} adresinin {count} farklı portuna "
    "{time_window} saniye içinde istenmemiş paket gönderdi. Kaynak portunu 53 gibi bir servise sabitleyen "
    "tarama (`nmap -g 53`) böyle görünür; sorguları kayda girmemiş bir sunucunun yanıtları da olabilir."
)
_TRACEROUTE = (
    "{src_ip} adresi {dst_ip} adresinin traceroute aralığındaki {count} farklı UDP portuna {time_window} saniye "
    "içinde paket gönderdi, yoldaki hiçbir yönlendiriciden yanıt almadı. Yanıtları süzülen bir traceroute ya da bu "
    "aralığa saklanan bir tarama olabilir."
)


def _find_unsolicited(ctx: DetectionContext, packets: list[PacketInfo]) -> list[ThreatFinding]:
    """Yanıta benzediği için sayılmayan paketlerden, karşılığında hiçbir istek görülmeyenler.

    Kayıt hedefin de konuştuğunu görüyorsa eksik istek anlamlıdır. Yalnız bir yönü gören kayıtta
    istek zaten görünmez: orada ancak ardışık portlar iz sayılır ve DNS yanıtı taşıyan paket hiç
    sayılmaz. DNS sunucusunun göndermeyeceği içerik (53'ten gelen, DNS olmayan) MEDIUM, gerisi LOW'dur.
    """
    if not packets:
        return []
    asked = set()
    speakers = set()
    for packet in ctx.packets:
        if packet.dst_port is not None:
            speakers.add(packet.src_ip)
            asked.add((packet.src_ip, packet.dst_ip, packet.dst_port))
    buckets: dict[tuple[str, str, int | None, bool], list[PacketInfo]] = defaultdict(list)
    for packet in packets:
        if (packet.dst_ip, packet.src_ip, packet.src_port) not in asked:
            is_foreign = (
                packet.src_port == 53 and packet.transport_protocol == "UDP" and packet.dns_query_name is None
                and not packet.dns_is_response
            )
            buckets[packet.src_ip or "", packet.dst_ip or "", packet.src_port, is_foreign].append(packet)

    findings: list[ThreatFinding] = []
    for (src_ip, dst_ip, _port, is_foreign), found in buckets.items():
        if len({packet.dst_port for packet in found}) < config.PORT_SCAN_PORT_THRESHOLD:
            continue
        is_two_way = dst_ip in speakers
        if not is_two_way:
            found = [packet for packet in found if not packet.dns_is_response]
        findings += _scan_window_for_threshold(
            ip_pair=(src_ip, dst_ip),
            packets_for_pair=found,
            time_window=config.PORT_SCAN_TIME_WINDOW_SECONDS,
            port_threshold=config.PORT_SCAN_PORT_THRESHOLD,
            rule_id="SEC-PORT-SCAN-001",
            title="Servis Portundan İstenmemiş Paketler",
            severity=ThreatSeverity.MEDIUM if is_foreign and is_two_way else ThreatSeverity.LOW,
            description_fmt=_UNSOLICITED,
            served=ctx.served_connections,
            only_sequential=not is_two_way,
        )
    return findings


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
    *,
    only_sequential: bool = False,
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
        if only_sequential and not _are_mostly_sequential(distinct_ports):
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


def _find_spread_scans(ctx: DetectionContext, reported: set[tuple[str | None, str | None]]) -> list[ThreatFinding]:
    """Kaynak başına eşiğin altında kalan taramalar: bir saate yayılmış ya da birçok kaynağa bölünmüş.

    Yalnız YANITSIZ ya da reddedilen SYN sayılır; açık servislerini kullanan istemciler tarama
    değildir. Bir daha denenen kapalı servisler de aynı izi bırakabildiğinden önem LOW'dur.
    """
    findings: list[ThreatFinding] = []
    pairs: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)
    targets: dict[str, list[PacketInfo]] = defaultdict(list)
    for packet in ctx.failed_syns:
        if is_valid_transport_packet(packet) and (packet.src_ip, packet.dst_ip) not in reported:
            pairs[packet.src_ip, packet.dst_ip].append(packet)  # type: ignore[index]
            targets[packet.dst_ip].append(packet)  # type: ignore[index]

    slow_targets = set()
    for pair, packets in pairs.items():
        if len({packet.dst_port for packet in packets}) < config.PORT_SCAN_SLOW_PORT_THRESHOLD:
            continue
        found = _scan_window_for_threshold(
            ip_pair=pair,
            packets_for_pair=packets,
            time_window=config.PORT_SCAN_SLOW_TIME_WINDOW_SECONDS,
            port_threshold=config.PORT_SCAN_SLOW_PORT_THRESHOLD,
            rule_id="SEC-PORT-SCAN-001",
            title="Yavaş Port Taraması Şüphesi",
            severity=ThreatSeverity.LOW,
            description_fmt=(
                "{src_ip} adresinin {dst_ip} üzerindeki {count} farklı porta yaptığı bağlantı istekleri "
                "{time_window} saniyelik pencerede yanıtsız kaldı ya da reddedildi. Hız eşiğinin altında kalmak "
                "için yavaşlatılmış bir tarama olabilir."
            ),
            served=ctx.served_connections,
        )
        if found:
            findings += found
            slow_targets.add(pair[1])

    window = config.PORT_SCAN_TIME_WINDOW_SECONDS
    for target, packets in targets.items():
        if target in slow_targets:
            continue
        packets.sort(key=lambda packet: packet.epoch_time)
        for left, right, ports in slide_distinct_windows(
            packets, window, config.PORT_SCAN_DISTRIBUTED_PORT_THRESHOLD, lambda packet: packet.dst_port
        ):
            found = packets[left:right]
            sources = sorted({packet.src_ip or "" for packet in found})
            if len(sources) < config.PORT_SCAN_DISTRIBUTED_SOURCE_THRESHOLD:
                continue
            findings.append(ThreatFinding(
                rule_id="SEC-PORT-SCAN-001",
                title="Dağıtık Port Taraması Şüphesi",
                severity=ThreatSeverity.LOW,
                description=(
                    f"{target} adresinin {len(ports)} farklı portuna {window} saniye içinde {len(sources)} farklı "
                    "kaynaktan gelen bağlantı istekleri yanıtsız kaldı ya da reddedildi; hiçbir kaynak tek başına "
                    "eşiğe ulaşmadı. Birçok adrese bölünmüş bir tarama olabilir."
                ),
                evidence={
                    "distinct_port_count": len(ports),
                    "distinct_source_count": len(sources),
                    "time_window_seconds": window,
                    "first_seen_epoch": found[0].epoch_time,
                    "last_seen_epoch": found[-1].epoch_time,
                    "sampled_ports": sorted(ports)[:10],  # type: ignore[type-var]
                    "sampled_sources": sources[:10],
                    "total_packets_in_window": len(found),
                },
                source="VARIOUS",
                destination=target,
                timestamp=found[0].epoch_time,
            ))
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

    replies: list[PacketInfo] = []
    probes: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)
    for pkt in ctx.packets:
        if (
            is_valid_transport_packet(pkt)
            and not (
                reflected and pkt.transport_protocol == "UDP"
                and (pkt.dns_is_response or pkt.length >= config.AMPLIFICATION_SAME_PORT_MIN_BYTES)
                and (pkt.src_ip, pkt.dst_ip, pkt.src_port) in reflected
                and (pkt.src_ip, pkt.dst_ip) not in refused_pairs
            )
            and initiators[connection_key(pkt)] == (pkt.src_ip, pkt.src_port or 0)
        ):
            if _is_traceroute_probe(pkt):
                probes[(pkt.src_ip, pkt.dst_ip)].append(pkt)  # type: ignore[index]
            elif _is_probable_response_packet(pkt) and (pkt.src_ip, pkt.dst_ip) not in refused_pairs:
                if (pkt.src_port or 0) < _FIRST_USER_PORT and not is_initial_syn(pkt):
                    replies.append(pkt)
            else:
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

    findings += _find_unsolicited(ctx, replies)
    probes = {pair: found for pair, found in probes.items() if len({p.dst_port for p in found}) >= port_threshold}
    traced = _collect_traced(ctx.packets) if probes else set()
    for (src_ip, dst_ip), found in probes.items():
        if src_ip not in traced:
            findings += _scan_window_for_threshold(
                ip_pair=(src_ip, dst_ip),
                packets_for_pair=found,
                time_window=time_window,
                port_threshold=port_threshold,
                rule_id="SEC-PORT-SCAN-001",
                title="Traceroute Aralığında Port Yoklaması",
                severity=ThreatSeverity.LOW,
                description_fmt=_TRACEROUTE,
                served=ctx.served_connections,
            )

    findings += _find_spread_scans(ctx, {(finding.source, finding.destination) for finding in findings})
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
