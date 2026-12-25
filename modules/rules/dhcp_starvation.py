# modules/rules/dhcp_starvation.py
"""DHCP havuzunu tüketme kuralı: SEC-DHCP-STARVE-001."""
import logging
from bisect import bisect_left, bisect_right
from collections import defaultdict
from typing import Final

import config
from modules.app_layer.dhcp import DhcpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

_NO_ADDRESS: Final[str] = "0.0.0.0"
_REQUESTS: Final[frozenset[str]] = frozenset({"DISCOVER", "REQUEST"})
_GROUP_BIT: Final[int] = 0x01  # tek bir ağ kartının adresinde olamaz
_LOCAL_BIT: Final[int] = 0x02  # üreticinin değil yazılımın verdiği adres


def _first_byte(mac: str) -> int:
    return int(mac[:2], 16)


def detect_dhcp_starvation(ctx: DetectionContext) -> list[ThreatFinding]:
    """Kısa sürede çok sayıda farklı donanım adresi adına DHCP isteği yapılmasını bulur.

    Saldırgan her istekte uydurma bir MAC kullanıp dağıtılacak adresleri bitirir;
    ardından çoğu zaman kendi DHCP sunucusunu devreye sokar.

    Elektrik kesintisinden dönen bir ofis de aynı anda yüzlerce istek gönderir.
    İkisini ayıran kesin iz, var olamayacak MAC'tir: rastgele üretilen adreslerin
    yarısında grup biti açıktır, gerçek bir ağ kartında hiç olmaz. Telefonların
    gizlilik için ürettiği rastgele MAC'lerde de bu bit kapalıdır.
    """
    logger.info("DHCP havuzu tüketme kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.DHCP_STARVE_TIME_WINDOW_SECONDS
    threshold = config.DHCP_STARVE_MAC_THRESHOLD

    # Röle, başka bir ağın isteklerini kendi adresiyle iletir; ağlar karıştırılırsa
    # kampüsün olağan toplamı saldırı gibi görünür.
    requests: dict[str, list[PacketInfo]] = defaultdict(list)
    offers: list[PacketInfo] = []
    for packet in ctx.app_packets:
        message = packet.app
        if not isinstance(message, DhcpMessage) or packet.epoch_time <= 0:
            continue
        if message.message_type in _REQUESTS:
            requests[packet.src_ip or _NO_ADDRESS].append(packet)
        elif message.message_type == "OFFER" and message.your_ip:
            offers.append(packet)
    offers.sort(key=lambda packet: packet.epoch_time)

    for origin, packets in requests.items():
        if len(packets) < threshold:
            continue
        packets.sort(key=lambda packet: packet.epoch_time)
        for left, right, macs in slide_distinct_windows(
            packets, time_window, threshold, lambda packet: packet.app.client_mac,
        ):
            window = packets[left:right]
            first_seen, last_seen = window[0].epoch_time, window[-1].epoch_time
            invalid_count = sum(bool(_first_byte(mac) & _GROUP_BIT) for mac in macs)
            local_count = sum(_first_byte(mac) & (_GROUP_BIT | _LOCAL_BIT) == _LOCAL_BIT for mac in macs)
            start = bisect_left(offers, first_seen, key=lambda packet: packet.epoch_time)
            end = bisect_right(offers, last_seen, key=lambda packet: packet.epoch_time)
            offered = {packet.app.your_ip for packet in offers[start:end] if packet.app.client_mac in macs}
            is_forged = invalid_count >= config.DHCP_STARVE_INVALID_MAC_COUNT
            note = (
                f"{invalid_count} adres gerçek bir ağ kartında bulunamaz; istekler uydurma adreslerle üretilmiş."
                if is_forged else
                "Aynı anda açılan çok sayıda makine (elektrik kesintisi sonrası, kalabalık kablosuz ağ) da bu izi "
                "bırakır."
            )
            findings.append(
                ThreatFinding(
                    rule_id="SEC-DHCP-STARVE-001",
                    title="DHCP Havuzunu Tüketme Şüphesi",
                    severity=ThreatSeverity.HIGH if is_forged else ThreatSeverity.MEDIUM,
                    description=(
                        f"{time_window} saniye içinde {len(macs)} farklı donanım adresi adına DHCP isteği yapıldı. "
                        f"Havuzdaki adresler biterse yeni makineler ağa bağlanamaz. {note}"
                    ),
                    evidence={
                        "distinct_mac_count": len(macs),
                        "invalid_mac_count": invalid_count,
                        "random_mac_count": local_count,
                        "request_count": len(window),
                        "offered_address_count": len(offered),
                        "relay_address": None if origin == _NO_ADDRESS else origin,
                        "time_window_seconds": time_window,
                        "first_seen_epoch": first_seen,
                        "last_seen_epoch": last_seen,
                        "sampled_macs": sorted(str(mac) for mac in macs)[:10],
                    },
                    # İsteklerin IP'si yoktur (0.0.0.0), röle ise yalnız iletendir;
                    # gönderen makine bu verilerle bilinemez.
                    source="VARIOUS",
                    destination=None,
                    timestamp=first_seen,
                )
            )

    logger.info("DHCP havuzu tüketme kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
