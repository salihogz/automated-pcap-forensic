# modules/rules/amplification.py
"""Yansıtma/yükseltme saldırısı kuralı: SEC-AMPLIFICATION-001."""
import logging
from collections import defaultdict
from typing import Final

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host, share_network
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

_SERVICE_NAMES: Final[dict[int, str]] = {
    17: "QOTD", 19: "CHARGEN", 53: "DNS", 111: "Portmap", 123: "NTP", 137: "NetBIOS", 161: "SNMP",
    389: "CLDAP", 1434: "MSSQL", 1900: "SSDP", 3283: "ARMS", 3702: "WS-Discovery", 5353: "mDNS",
    11211: "Memcached",
}


def _is_group_address(ip: str) -> bool:
    """Bir istekle birden çok makineye seslenen adres mi? (çoklu yayın ya da ağ yayını)

    `ipaddress` yerine metne bakılır: bu denetim her farklı istek için çalışır.
    """
    if ":" in ip:
        return ip.lower().startswith("ff")
    first, _, _ = ip.partition(".")
    return ip.endswith(".255") or (first.isdigit() and 224 <= int(first) <= 239)


def detect_amplification(ctx: DetectionContext) -> list[ThreatFinding]:
    """Kurbanın hiç istemediği büyük UDP yanıtlarının çok sayıda sunucudan gelmesini tespit eder.

    Saldırgan, kaynak adresi yerine kurbanınkini yazarak açık sunuculara küçük
    istekler gönderir; büyük yanıtlar kurbana gider. Kurbanın o sunucuya istek
    göndermemiş olması bunu kalabalık bir DNS çözücüsünden ayırır.

    SEC-UDP-FLOOD-001'den FARKI: o kural yalnız hacme bakar. Bu kural yöntemi ve
    kötüye kullanılan servisi adlandırır, düşük hacimde de çalışır.

    Yalnız gelen yönü içeren bir kayıtta istekler görünmez ve çok sayıda sunucuya
    soran bir çözücü de aynı izi bırakır.
    """
    logger.info("Yansıtma saldırısı kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.AMPLIFICATION_TIME_WINDOW_SECONDS
    ports = config.AMPLIFICATION_PORTS

    # (isteyen, sunucu, port) ve grup adresine sorulanlar için (isteyen, port).
    requests: set[tuple[str, str, int]] = set()
    group_requests: set[tuple[str, int]] = set()
    for pkt in ctx.packets:
        if pkt.transport_protocol == "UDP" and pkt.src_ip and pkt.dst_ip and pkt.dst_port in ports:
            request = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
            if request not in requests:
                requests.add(request)
                if _is_group_address(pkt.dst_ip):
                    group_requests.add((pkt.src_ip, pkt.dst_port))

    replies: dict[tuple[str, int], list[PacketInfo]] = defaultdict(list)
    # Büyük yanıt IP parçalarına bölünür; ilk olmayan parçada port yoktur ama hacmin çoğu oradadır.
    fragments: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)
    for pkt in ctx.packets:
        if pkt.transport_protocol == "UDP" and pkt.src_port is None and pkt.src_ip and pkt.dst_ip:
            fragments[pkt.src_ip, pkt.dst_ip].append(pkt)
        if (
            pkt.transport_protocol != "UDP" or pkt.src_port not in ports
            or not pkt.src_ip or not pkt.dst_ip or pkt.epoch_time <= 0
            or (pkt.dst_ip, pkt.src_ip, pkt.src_port) in requests
        ):
            continue
        # NTP istemcisi ve eski DNS çözücüleri isteği de servis portundan gönderir;
        # sunucuya gelen bu küçük paketler yanıt değildir.
        if pkt.dst_port == pkt.src_port and pkt.length < config.AMPLIFICATION_SAME_PORT_MIN_BYTES:
            continue
        replies[pkt.dst_ip, pkt.src_port].append(pkt)

    for (dst_ip, service_port), packets in replies.items():
        if len(packets) < config.AMPLIFICATION_SERVER_THRESHOLD or _is_group_address(dst_ip):
            continue
        if (dst_ip, service_port) in group_requests:
            # SSDP ve benzerinde tek çoklu yayın isteğine ağdaki her cihaz yanıt
            # verir. Dış sunucular o isteği alamaz, yanıtları istenmemiş sayılır.
            local = {
                ip for ip in {p.src_ip for p in packets if p.src_ip}
                if not is_external_host(ip) or share_network(ip, dst_ip)
            }
            packets = [p for p in packets if p.src_ip not in local]

        packets.sort(key=lambda p: p.epoch_time)
        for left, right, servers in slide_distinct_windows(
            packets, time_window, config.AMPLIFICATION_SERVER_THRESHOLD, lambda p: p.src_ip
        ):
            window = packets[left:right]
            total_bytes = sum(p.length for p in window) + sum(
                p.length for server in servers for p in fragments.get((str(server), dst_ip), ())
                if window[0].epoch_time <= p.epoch_time <= window[-1].epoch_time + 1
            )
            if total_bytes < config.AMPLIFICATION_MIN_BYTES:
                continue
            service = _SERVICE_NAMES.get(service_port, "UDP")
            findings.append(
                ThreatFinding(
                    rule_id="SEC-AMPLIFICATION-001",
                    title="Yansıtma (Amplification) Saldırısı Tespiti",
                    severity=ThreatSeverity.HIGH,
                    description=(
                        f"{dst_ip} adresine {time_window} saniye içinde {len(servers)} farklı {service} "
                        f"sunucusundan (kaynak port {service_port}) istemediği {len(window)} yanıt geldi. "
                        "Sunucular büyük olasılıkla saldırgan değil, kurbanın adresiyle kandırılmış aracıdır."
                    ),
                    evidence={
                        "reflector_port": service_port,
                        "distinct_source_count": len(servers),
                        "packet_count": len(window),
                        "total_bytes": total_bytes,
                        "time_window_seconds": time_window,
                        "first_seen_epoch": window[0].epoch_time,
                        "last_seen_epoch": window[-1].epoch_time,
                        "sampled_sources": sorted(map(str, servers))[:10],
                    },
                    source="VARIOUS",
                    destination=dst_ip,
                    timestamp=window[0].epoch_time,
                )
            )

    logger.info("Yansıtma saldırısı kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
