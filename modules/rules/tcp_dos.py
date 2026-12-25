# modules/rules/tcp_dos.py
"""TCP hizmet engelleme kuralları: SEC-TCP-FLOOD-001 ve SEC-SLOWLORIS-001."""
import logging
from collections import Counter, defaultdict
from math import inf
from statistics import median

import config
from modules.app_layer.http import HttpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import ConnectionKey, connection_key, is_initial_syn
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow
from modules.rules.windows import slide_count_windows

logger = logging.getLogger(__name__)

# Zaman damgalı bir TCP paketinin Ethernet, IPv4 ve TCP başlıkları.
_HEADER_BYTES = 66


def _packet_kind(flags: str) -> str | None:
    """Flood'da sayılan paket türü; SYN flood'unu SEC-SYN-FLOOD-001 görür."""
    if "R" in flags:
        return "RST"
    if "A" in flags:
        return "SYN-ACK" if "S" in flags else "ACK"
    # ACK taşımayan FIN, PSH, URG ya da bayraksız paket hiçbir geçerli bağlantıda bulunmaz.
    return "FIN" if "F" in flags else "Geçersiz bayrak"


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


def _header_bytes(address: str) -> int:
    """Veri taşımayan paketin boyu; IPv6 başlığı 20 bayt daha uzundur."""
    return _HEADER_BYTES + (20 if ":" in address else 0)


def _is_starved(flow: Flow) -> bool:
    """Uzun süre açık kalıp neredeyse hiç veri taşımayan bir web bağlantısı mı?

    Başlıklar düşülür: saldırı saatlerce sürerse yalnız onay paketleri bile
    kilobaytlar tutar ve bağlantı veri taşıyor gibi görünürdü.
    """
    header = _header_bytes(flow.src_ip)
    return (
        flow.protocol == "TCP" and flow.established and flow.dst_port in config.SLOWLORIS_PORTS
        and flow.duration >= config.SLOWLORIS_MIN_DURATION_SECONDS
        and flow.received_bytes - flow.received_packets * header <= config.SLOWLORIS_MAX_REPLY_BYTES
        and flow.sent_bytes - flow.sent_packets * header
        <= flow.duration * config.SLOWLORIS_MAX_SENT_BYTES_PER_SECOND
    )


def _peak_concurrency(flows: list[Flow]) -> tuple[int, float]:
    """Aynı anda açık en çok bağlantı ve o ana ilk ulaşılan zaman.

    Aynı anda kapanan ve açılan iki bağlantı üst üste binmiş sayılmaz (-1 önce gelir).
    """
    events = sorted([(f.first_seen, 1) for f in flows] + [(f.last_seen, -1) for f in flows])
    current = peak = 0
    peak_time = events[0][0]
    for time, change in events:
        current += change
        if current > peak:
            peak, peak_time = current, time
    return peak, peak_time


def _find_idle(packets: list[PacketInfo], flows: list[Flow]) -> set[ConnectionKey]:
    """İsteği tamamen yanıtlanmış ve ardından susmuş bağlantılar: vekil sunucunun boşta havuzu.

    Slowloris'te istek hiç bitmez. Yanıttan sonra yine veri gönderen (yeni bir yarım istek)
    ya da yanıtın tamamını almayan (yavaş okuma) bağlantı boşta sayılmaz.
    """
    keys = {flow.key for flow in flows}
    clients = {(flow.key, flow.src_ip, flow.src_port) for flow in flows}
    idle: set[ConnectionKey] = set()
    for packet in packets:
        if packet.transport_protocol != "TCP" or (key := connection_key(packet)) not in keys:
            continue
        if (key, packet.src_ip, packet.src_port) not in clients:
            if isinstance(packet.app, HttpMessage) and packet.app.is_response and _is_complete(packet.app):
                idle.add(key)
        # Keep-alive yoklaması en çok bir bayt taşır ve PSH içermez; kısa bir başlık satırı içerir.
        elif packet.length > _header_bytes(packet.src_ip or "") + 1 or "P" in (packet.tcp_flags or ""):
            idle.discard(key)
    return idle


def _is_complete(response: HttpMessage) -> bool:
    """Yanıtın gövdesi bu bağlantıda görülen azıcık veriye sığıyor mu?"""
    if response.content_length is None:
        return response.status in (204, 304)
    return response.content_length <= config.SLOWLORIS_MAX_REPLY_BYTES


def detect_slowloris(ctx: DetectionContext) -> list[ThreatFinding]:
    """Bir web sunucusunun bağlantılarını çok az veriyle uzun süre meşgul eden kaynağı tespit eder.

    Hacim kuralları bunu göremez: saldırının bütün trafiği saniyede birkaç pakettir.
    Tarayıcı da boşta bağlantı tutar ama birkaç tanedir ve sunucu en az bir sayfa
    göndermiştir; NAT arkasındaki kalabalık bir ofis de bu yüzden elenir.

    MEDIUM önem bilinçlidir: yanıtı bekleten (long polling) bir uygulamaya aynı
    adresten bağlanan çok sayıda istemci de aynı izi bırakır. Bağlantıların çoğu yanıtını
    almış ve boşta bekliyorsa önem LOW'dur; saldırgan da önce bir istek tamamlayabilir
    ya da ikinci isteği yarım bırakabilir, bu yüzden bulgu susmaz.
    """
    logger.info("Slowloris kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    services: dict[tuple[str, str, int], list[Flow]] = defaultdict(list)
    for flow in ctx.flows:
        if _is_starved(flow):
            services[flow.src_ip, flow.dst_ip, flow.dst_port].append(flow)

    crowded = [
        (service, flows, *_peak_concurrency(flows)) for service, flows in services.items()
        if len(flows) >= config.SLOWLORIS_CONNECTION_THRESHOLD
    ]
    crowded = [item for item in crowded if item[2] >= config.SLOWLORIS_CONNECTION_THRESHOLD]
    # Paketler bütün hizmetler için BİR kez gezilir; hizmet başına gezmek karesel büyüyordu.
    idle = _find_idle(ctx.packets, [flow for item in crowded for flow in item[1]]) if crowded else set()
    for (src_ip, dst_ip, dst_port), flows, peak, peak_time in crowded:
        unfinished = [flow for flow in flows if flow.key not in idle]
        is_pool = not unfinished or _peak_concurrency(unfinished)[0] < config.SLOWLORIS_CONNECTION_THRESHOLD
        findings.append(
            ThreatFinding(
                rule_id="SEC-SLOWLORIS-001",
                title="Yavaş HTTP (Slowloris) Saldırısı Tespiti",
                severity=ThreatSeverity.LOW if is_pool else ThreatSeverity.MEDIUM,
                description=(
                    f"{src_ip}, {dst_ip} adresindeki web sunucusunda (port {dst_port}) aynı anda {peak} "
                    "bağlantıyı neredeyse hiç veri taşımadan açık tuttu. Sunucunun bağlantı sınırını "
                    "doldurma girişimi olabilir."
                    + (" Bağlantıların çoğu isteğinin yanıtını almış ve boşta bekliyor; vekil sunucunun ya da "
                       "uygulamanın bağlantı havuzu da böyle görünür." if is_pool else "")
                ),
                evidence={
                    "concurrent_connection_count": peak,
                    "connection_count": len(flows),
                    "target_port": dst_port,
                    "median_duration_seconds": round(median(f.duration for f in flows), 1),
                    "median_sent_bytes": round(median(f.sent_bytes for f in flows)),
                    "median_received_bytes": round(median(f.received_bytes for f in flows)),
                    "first_seen_epoch": flows[0].first_seen,
                    "last_seen_epoch": max(f.last_seen for f in flows),
                },
                source=src_ip,
                destination=dst_ip,
                timestamp=peak_time,
            )
        )

    logger.info("Slowloris kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
