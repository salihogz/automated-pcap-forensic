# modules/rules/icmp_tunnel.py
"""ICMP tüneli kuralı: SEC-ICMP-TUNNEL-001."""
import logging
from collections import defaultdict
from typing import Final

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

_ECHO_REQUEST_TYPES: Final[frozenset[int]] = frozenset({8, 128})
_ECHO_REPLY_TYPES: Final[frozenset[int]] = frozenset({0, 129})


def _collect_echo_pairs(packets: list[PacketInfo]) -> dict[tuple[str, str], list[PacketInfo]]:
    """(isteği gönderen, yanıtlayan) -> iki yönün echo paketleri, zaman sırasında."""
    pairs: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)
    for packet in packets:
        if (
            packet.transport_protocol not in ("ICMP", "ICMPv6")
            or packet.src_ip is None or packet.dst_ip is None
            or packet.epoch_time <= 0
        ):
            continue
        if packet.icmp_type in _ECHO_REQUEST_TYPES:
            pairs[packet.src_ip, packet.dst_ip].append(packet)
        elif packet.icmp_type in _ECHO_REPLY_TYPES:
            pairs[packet.dst_ip, packet.src_ip].append(packet)
    for pair_packets in pairs.values():
        pair_packets.sort(key=lambda packet: packet.epoch_time)
    return pairs


def _collect_mismatched_replies(echo_packets: list[PacketInfo]) -> list[PacketInfo]:
    """Az önce gönderilmiş hiçbir istekle aynı boyda olmayan yanıtlar.

    Hiç istek yoksa boş döner: tek yönlü kayıtta ya da yansıtmalı flood'da
    yanıtın neye karşılık geldiği bilinemez, her yanıt uyumsuz görünürdü.
    """
    last_request_times: dict[int, float] = {}
    mismatched: list[PacketInfo] = []
    for packet in echo_packets:
        if packet.icmp_type in _ECHO_REQUEST_TYPES:
            last_request_times[packet.length] = packet.epoch_time
            continue
        requested_at = last_request_times.get(packet.length)
        if requested_at is None or packet.epoch_time - requested_at > config.ICMP_TUNNEL_REPLY_TIMEOUT_SECONDS:
            mismatched.append(packet)
    return mismatched if last_request_times else []


def detect_icmp_tunnel(ctx: DetectionContext) -> list[ThreatFinding]:
    """İki host arasında echo paketleriyle veri taşınmasını tespit eder.

    Echo yanıtı, isteğin verisini AYNEN geri göndermek zorundadır (RFC 792, RFC
    4443); boyu da isteğinkiyle aynıdır. Boyu ne olursa olsun sıradan ping, büyük
    ping ve MTU keşfi bu kurala uyar. Tünelde yanıt kendi verisini taşır ve boyu
    istekten bağımsız değişir.

    Tek bir farklı boy yetmez: bazı sunucular büyük ping'in yanıtını sabit bir
    boya kısaltır, Ethernet de kısa paketi 60 bayta tamamlar.
    """
    logger.info("ICMP tüneli kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.ICMP_TUNNEL_TIME_WINDOW_SECONDS

    for (src_ip, dst_ip), echo_packets in _collect_echo_pairs(ctx.packets).items():
        replies = _collect_mismatched_replies(echo_packets)
        for left, right, sizes in slide_distinct_windows(
            replies, time_window, config.ICMP_TUNNEL_SIZE_THRESHOLD, lambda packet: packet.length
        ):
            window = replies[left:right]
            # İki yönün boyu kayıtta sabit farkla görünebilir (yalnız bir yönde VLAN
            # etiketi); o zaman MTU keşfinin birkaç yanıtı da uyumsuz sayılır.
            if len(window) < config.ICMP_TUNNEL_REPLY_THRESHOLD:
                continue
            findings.append(
                ThreatFinding(
                    rule_id="SEC-ICMP-TUNNEL-001",
                    title="ICMP Tüneli Tespiti",
                    severity=ThreatSeverity.HIGH,
                    description=(
                        f"{src_ip} ile {dst_ip} arasında {time_window} saniye içinde, boyu hiçbir istekle "
                        f"uyuşmayan {len(window)} ping yanıtı görüldü ({len(sizes)} farklı boy). Olağan ping "
                        "yanıtı isteğin aynısıdır; bu trafik ping paketlerinin içinde veri taşındığını gösterir."
                    ),
                    evidence={
                        "mismatched_reply_count": len(window),
                        "distinct_reply_size_count": len(sizes),
                        "smallest_reply_bytes": min(sizes),
                        "largest_reply_bytes": max(sizes),
                        "total_bytes": sum(packet.length for packet in window),
                        "time_window_seconds": time_window,
                        "first_seen_epoch": window[0].epoch_time,
                        "last_seen_epoch": window[-1].epoch_time,
                    },
                    source=src_ip,
                    destination=dst_ip,
                    timestamp=window[0].epoch_time,
                )
            )

    logger.info("ICMP tüneli kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
