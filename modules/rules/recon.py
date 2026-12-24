# modules/rules/recon.py
"""Keşif kuralları: SEC-STEALTH-SCAN-001 ve SEC-PING-SWEEP-001."""
import logging
from collections import defaultdict
from functools import lru_cache
from typing import Final

import config
from config import DEFAULT_FLAGS
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import is_valid_transport_packet
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

# Bayraklar -> tarama türü (harf sırası ayrıştırıcınınkiyle aynıdır)
# DEFAULT_FLAGS bir ayar değil, ayrıştırıcının "bayrak yok" işaretidir; bu yüzden
# adıyla alınır ve rapordaki eşikler arasında yer almaz.
_SCAN_TYPES: Final[dict[str, str]] = {"F": "FIN", DEFAULT_FLAGS: "NULL", "FPU": "XMAS"}
_ECN_BITS: Final[dict[int, None]] = str.maketrans("", "", "ECN")

# ICMPv4 ve ICMPv6 echo isteği
_ECHO_REQUEST_TYPES: Final[tuple[int, int]] = (8, 128)


@lru_cache(maxsize=1024)
def _stealth_scan_type(flags: str) -> str | None:
    """Bayraklar gizli tarama paketine aitse türü, değilse None.

    ECN bitleri yok sayılır: saldırgan taramaya iki bit ekleyerek kuralı
    atlatamasın. Bayraksız paketin değeri ("NONE") bu harfleri içerdiği için
    önce olduğu gibi aranır.
    """
    return _SCAN_TYPES.get(flags) or _SCAN_TYPES.get(flags.translate(_ECN_BITS) or DEFAULT_FLAGS)


def detect_stealth_scan(ctx: DetectionContext) -> list[ThreatFinding]:
    """Tek hedefin çok sayıda portuna FIN, NULL ya da XMAS paketi gönderilmesini bulur.

    SEC-PORT-SCAN-001'den FARKI: o kural bayrağa bakmadan port sayar ve hızlı bir
    gizli taramada o da alarm verir; bu kural yöntemi adlandırır ve bayraklar
    tek başına şüpheli olduğu için daha az porta, daha uzun süreye yayılmış
    taramayı da yakalar. Kurulu bir bağlantıda SYN dışındaki her paket ACK taşır (olağan kapanış "FA"dır);
    ACK'siz bu üç bileşimi sıradan bir TCP yığını üretmez. Yine de tek bir bozuk
    paket alarm vermesin diye farklı port sayısı aranır.

    Türler birlikte sayılır: portları türler arasında bölüştüren bir tarama da
    aynı taramadır.
    """
    logger.info("Gizli tarama kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.STEALTH_SCAN_TIME_WINDOW_SECONDS

    probes: dict[tuple[str | None, str | None], list[PacketInfo]] = defaultdict(list)
    for pkt in ctx.packets:
        if pkt.transport_protocol != "TCP" or not pkt.tcp_flags:
            continue
        if _stealth_scan_type(pkt.tcp_flags) and is_valid_transport_packet(pkt):
            probes[pkt.src_ip, pkt.dst_ip].append(pkt)

    for (src_ip, dst_ip), packets in probes.items():
        packets.sort(key=lambda p: p.epoch_time)
        for left, right, ports in slide_distinct_windows(
            packets, time_window, config.STEALTH_SCAN_PORT_THRESHOLD, lambda p: p.dst_port
        ):
            window = packets[left:right]
            scan_types = sorted({str(_stealth_scan_type(p.tcp_flags or "")) for p in window})
            findings.append(
                ThreatFinding(
                    rule_id="SEC-STEALTH-SCAN-001",
                    title="Gizli Port Taraması Tespiti",
                    severity=ThreatSeverity.HIGH,
                    description=(
                        f"{src_ip}, {dst_ip} adresinin {len(ports)} farklı portuna {time_window} saniye içinde "
                        f"olağan TCP trafiğinde görülmeyen {'/'.join(scan_types)} paketleri gönderdi. Bu yöntem, "
                        "yalnız bağlantı isteklerini izleyen denetimleri atlatmak için kullanılır."
                    ),
                    evidence={
                        "scan_types": scan_types,
                        "distinct_port_count": len(ports),
                        "packet_count": len(window),
                        "time_window_seconds": time_window,
                        "first_seen_epoch": window[0].epoch_time,
                        "last_seen_epoch": window[-1].epoch_time,
                        "sampled_ports": sorted(ports)[:20],  # type: ignore[type-var]
                    },
                    source=src_ip,
                    destination=dst_ip,
                    timestamp=window[0].epoch_time,
                )
            )

    logger.info("Gizli tarama kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings


def detect_ping_sweep(ctx: DetectionContext) -> list[ThreatFinding]:
    """Tek kaynağın kısa sürede çok sayıda farklı hosta ping atmasını bulur.

    SEC-ICMP-FLOOD-001'den FARKI: o kural tek hedefe giden paketlerin
    hacmini, bu kural hedeflerin çeşitliliğini ölçer. Yanıtlar sayılmaz; yoksa
    herkesin ping attığı bir sunucu keşif yapıyor görünürdü.

    Ağ izleme yazılımları da düzenli olarak aynısını yapar, bu yüzden LOW.
    """
    logger.info("Ping ile ağ keşfi kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.PING_SWEEP_TIME_WINDOW_SECONDS

    requests: dict[str, list[PacketInfo]] = defaultdict(list)
    for pkt in ctx.packets:
        if pkt.icmp_type in _ECHO_REQUEST_TYPES and pkt.src_ip and pkt.dst_ip and pkt.epoch_time > 0:
            requests[pkt.src_ip].append(pkt)

    for src_ip, packets in requests.items():
        packets.sort(key=lambda p: p.epoch_time)
        for left, right, hosts in slide_distinct_windows(
            packets, time_window, config.PING_SWEEP_HOST_THRESHOLD, lambda p: p.dst_ip
        ):
            window = packets[left:right]
            findings.append(
                ThreatFinding(
                    rule_id="SEC-PING-SWEEP-001",
                    title="Ping ile Ağ Keşfi",
                    severity=ThreatSeverity.LOW,
                    description=(
                        f"{src_ip} adresi {time_window} saniye içinde {len(hosts)} farklı hosta ping attı. Ağdaki "
                        "açık makineleri arıyor olabilir; ağ izleme yazılımları da aynısını yapar."
                    ),
                    evidence={
                        "distinct_host_count": len(hosts),
                        "packet_count": len(window),
                        "time_window_seconds": time_window,
                        "first_seen_epoch": window[0].epoch_time,
                        "last_seen_epoch": window[-1].epoch_time,
                        "sampled_hosts": sorted(str(ip) for ip in hosts)[:10],
                    },
                    source=src_ip,
                    destination=None,
                    timestamp=window[0].epoch_time,
                )
            )

    logger.info("Ping ile ağ keşfi kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
