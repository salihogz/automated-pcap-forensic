# modules/rules/tcp_dos.py
"""TCP hizmet engelleme kuralı: SEC-TCP-FLOOD-001."""
import logging
from collections import Counter, defaultdict
from math import inf

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import ConnectionKey, connection_key, is_initial_syn
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow
from modules.rules.windows import slide_count_windows

logger = logging.getLogger(__name__)


def _packet_kind(flags: str) -> str | None:
    """Flood'da sayılan paket türü; SYN flood'unu SEC-SYN-FLOOD-001 görür."""
    if "R" in flags:
        return "RST"
    if "A" in flags:
        return "SYN-ACK" if "S" in flags else "ACK"
    return None


def _flood_candidates(flows: list[Flow], threshold: int) -> set[ConnectionKey]:
    """Eşik kadar bağlantısız paket almış olabilecek adreslerin, başlangıcı görülmemiş bağlantıları.

    Paketleri tek tek eşleştirmek pahalıdır; sıradan kayıtlarda bağlantıların
    neredeyse hepsi burada elenir.
    """
    headless = [flow for flow in flows if flow.protocol == "TCP" and not flow.saw_start]
    received: Counter[str] = Counter()
    for flow in headless:
        received[flow.dst_ip] += flow.sent_packets
        received[flow.src_ip] += flow.received_packets
    ends = (((flow.src_ip, flow.src_port), (flow.dst_ip, flow.dst_port)) for flow in headless)
    return {
        (first, second) if first <= second else (second, first)
        for first, second in ends
        if received[first[0]] >= threshold or received[second[0]] >= threshold
    }


def _collect_orphan_packets(
    packets: list[PacketInfo], candidate_keys: set[ConnectionKey]
) -> tuple[dict[str, list[PacketInfo]], set[ConnectionKey]]:
    """Hedef -> hiçbir bağlantıya ait olmayan paketler; ve hedefin RST ile reddettiği bağlantılar.

    SYN'i görülmemiş olmak yetmez: kayıt büyük bir indirmenin ortasında da
    başlayabilir. Orada hedef RST dışında paketler gönderir; saldırıda ise ya
    susar ya da her pakete RST döner.
    """
    # Değerler ilk görülme zamanıdır: aynı portlardan SONRA açılan bir bağlantı
    # (ACK flood'unu izleyen SYN flood'u gibi) önceki paketleri açıklamaz.
    opened: dict[ConnectionKey, float] = {}
    talked: dict[tuple[ConnectionKey, str], float] = {}
    syn_acks: set[tuple[ConnectionKey, str]] = set()
    continued: set[tuple[ConnectionKey, str]] = set()
    rejected: set[tuple[ConnectionKey, str]] = set()
    candidates: list[tuple[ConnectionKey, PacketInfo]] = []

    for packet in packets:
        if (
            packet.transport_protocol != "TCP" or not packet.src_ip or not packet.dst_ip
            or packet.src_port is None or packet.dst_port is None or packet.epoch_time <= 0
        ):
            continue
        key = connection_key(packet)
        if key not in candidate_keys:
            continue
        time = packet.epoch_time
        if is_initial_syn(packet):
            opened[key] = min(time, opened.get(key, time))
            continue
        kind = _packet_kind(packet.tcp_flags or "")
        side = (key, packet.src_ip)
        if kind == "RST":
            rejected.add(side)
        else:
            talked[side] = min(time, talked.get(side, time))
            if kind == "SYN-ACK":
                syn_acks.add(side)
            elif kind:
                continued.add(side)
        if kind:
            candidates.append((key, packet))

    # Tek yönlü kayıtta istemcinin SYN'i görünmez, ama SYN-ACK'ten başka paket de
    # gönderen sunucu bağlantının kurulduğunu gösterir.
    established = {key for key, _ip in syn_acks & continued}
    targets: dict[str, list[PacketInfo]] = defaultdict(list)
    refused: set[ConnectionKey] = set()
    for key, packet in candidates:
        if packet.dst_ip is None or key in established:
            continue
        explained_since = min(opened.get(key, inf), talked.get((key, packet.dst_ip), inf))
        if packet.epoch_time >= explained_since:
            continue
        targets[packet.dst_ip].append(packet)
        if (key, packet.dst_ip) in rejected:
            refused.add(key)
    return targets, refused


def _is_port_scan(packets: list[PacketInfo], sources: set[str]) -> bool:
    """ACK taraması mı? Tek kaynak her porta bir iki paket yollar; flood bir servise yığılır.

    SYN-ACK bunun dışındadır: yansıtmada hedef port, sahte SYN'in rastgele kaynak portudur.
    """
    if len(sources) > 1 or any("S" in (p.tcp_flags or "") for p in packets):
        return False
    return len({p.dst_port for p in packets}) * 2 > len(packets)


def detect_tcp_flood(ctx: DetectionContext) -> list[ThreatFinding]:
    """Kurulmuş bağlantısı olmayan ACK, RST ya da SYN-ACK paketlerinin tek hedefe yığılmasını tespit eder.

    HEDEFE göre gruplanır: kaynaklar sahte ya da yansıtıcı olarak kullanılan
    sunuculardır, SYN-ACK yansıtmasında hedef port da her pakette değişir.

    Hedef susuyorsa paket değil FARKLI BAĞLANTI sayılır: yalnız bir yönü gören bir
    kayıtta süren tek bir indirmenin onayları da yanıtsız binlerce ACK'tir.
    """
    logger.info("TCP flood kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.TCP_FLOOD_TIME_WINDOW_SECONDS
    threshold = config.TCP_FLOOD_PACKET_THRESHOLD

    candidate_keys = _flood_candidates(ctx.flows, threshold)
    if not candidate_keys:
        return findings
    targets, refused = _collect_orphan_packets(ctx.packets, candidate_keys)
    for dst_ip, packets in targets.items():
        if len(packets) < threshold:
            continue
        packets.sort(key=lambda p: p.epoch_time)
        for left, right in slide_count_windows(packets, time_window, threshold):
            window = packets[left:right]
            keys = [connection_key(p) for p in window]
            connections = set(keys)
            refused_packets = sum(key in refused for key in keys)
            if refused_packets + len(connections - refused) < threshold:
                continue
            sources = {p.src_ip for p in window if p.src_ip}
            if _is_port_scan(window, sources):
                continue

            kinds = Counter(_packet_kind(p.tcp_flags or "") for p in window)
            kind = kinds.most_common(1)[0][0]
            reflected = kind == "SYN-ACK"
            # Yansıtmada sabit kalan, aracı sunucunun portudur; flood'da hedefinki.
            port, port_count = Counter(p.src_port if reflected else p.dst_port for p in window).most_common(1)[0]
            evidence = {
                "packet_count": len(window),
                "connection_count": len(connections),
                "distinct_source_count": len(sources),
                "tcp_packet_types": [f"{name}: {count}" for name, count in kinds.most_common()],
                "total_bytes": sum(p.length for p in window),
                "time_window_seconds": time_window,
                "first_seen_epoch": window[0].epoch_time,
                "last_seen_epoch": window[-1].epoch_time,
                "sampled_sources": sorted(sources)[:10],
            }
            if port_count * 2 > len(window):
                evidence["reflector_port" if reflected else "target_port"] = port
            method = (
                "Kurbanın adresiyle gönderilmiş sahte SYN'lere sunucuların verdiği yanıtlar (yansıtma) olabilir."
                if reflected else "Hedefi ya da önündeki güvenlik duvarını yormak için gönderilmiş olabilir."
            )
            findings.append(
                ThreatFinding(
                    rule_id="SEC-TCP-FLOOD-001",
                    title=f"TCP {kind} Flood Saldırısı Tespiti",
                    severity=ThreatSeverity.HIGH,
                    description=(
                        f"{dst_ip} adresine {time_window} saniye içinde hiçbir bağlantıya ait olmayan "
                        f"{len(window)} TCP paketi geldi, çoğu {kind} ({len(sources)} farklı kaynak IP). {method}"
                    ),
                    evidence=evidence,
                    source=next(iter(sources)) if len(sources) == 1 else "VARIOUS",
                    destination=dst_ip,
                    timestamp=window[0].epoch_time,
                )
            )

    logger.info("TCP flood kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
