# modules/rules/slow_exfiltration.py
"""Uzun süreye yayılmış veri sızdırma kuralı: SEC-SLOW-EXFIL-001."""
import logging
from collections import defaultdict
from typing import NamedTuple

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host, share_network
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow
from modules.rules.windows import slide_count_windows

logger = logging.getLogger(__name__)

type HostPair = tuple[str, str]


class _Upload(NamedTuple):
    """Dışarıya veri taşıyan tek bir bağlantı; yönü bağlantıyı kimin açtığından bağımsızdır."""

    epoch_time: float
    last_seen: float
    pair: HostPair
    port: int
    sent: int
    received: int


def _find_upload(flow: Flow) -> _Upload | None:
    """Akış dışarıya tek yönlü bir aktarımsa onu iç uçtan dış uca doğru verir.

    Bağlantıyı dışarısı açmış olabilir (içerideki bir arka kapıdan dosya çekme),
    bu yüzden iki yön de sınanır. Yanıtsız akış sayılmaz: dışarıya yapılan bir
    SYN ya da UDP flood'u veri aktarımı değildir.
    """
    ratio = config.SLOW_EXFIL_MIN_SENT_RATIO
    if not flow.sent_packets or not flow.received_packets:
        return None
    if flow.sent_bytes >= ratio * flow.received_bytes:
        pair, sent, received = (flow.src_ip, flow.dst_ip), flow.sent_bytes, flow.received_bytes
    elif flow.received_bytes >= ratio * flow.sent_bytes:
        pair, sent, received = (flow.dst_ip, flow.src_ip), flow.received_bytes, flow.sent_bytes
    else:
        return None

    inner, outer = pair
    if not is_external_host(outer):
        return None
    # IPv6'da iç makineler de genel adres taşır; orada bağlantıyı açıp veri
    # yükleyen taraf içeride sayılır (SEC-EXFIL-001 ile aynı kabul).
    if is_external_host(inner) and (":" not in inner or inner != flow.src_ip or share_network(inner, outer)):
        return None
    return _Upload(flow.first_seen, flow.last_seen, pair, flow.dst_port, sent, received)


def _find_fast_pairs(packets: list[PacketInfo], pairs: set[HostPair]) -> set[HostPair]:
    """SEC-EXFIL-001'in zaten bildirdiği çiftler; aynı aktarım ikinci kez raporlanmaz."""
    buckets: dict[HostPair, list[PacketInfo]] = defaultdict(list)
    for packet in packets:
        pair = (packet.src_ip, packet.dst_ip)
        if pair in pairs and packet.epoch_time > 0:
            buckets[pair].append(packet)
    return {
        pair for pair, sent in buckets.items()
        if any(slide_count_windows(
            sorted(sent, key=lambda packet: packet.epoch_time),
            config.EXFILTRATION_TIME_WINDOW_SECONDS, config.EXFILTRATION_THRESHOLD, lambda packet: packet.length,
        ))
    }


def detect_slow_exfiltration(ctx: DetectionContext) -> list[ThreatFinding]:
    """SEC-EXFIL-001'in hız eşiğinin altında kalan, saatlere yayılmış dışa aktarımı bulur.

    Oran BAĞLANTI başına aranır: aynı sunucudan yapılan bir indirme, ona giden
    aktarımı gizlemesin. Bir bağlantının bütün baytları başladığı ana yazılır;
    günlerce açık kalan tek bağlantıdan sızdırma da böylece görülür.

    Yedekleme ve bulut eşitlemesi aynı izi bırakır; bu yüzden önem MEDIUM'dur.
    """
    logger.info("Yavaş veri sızdırma kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.SLOW_EXFIL_TIME_WINDOW_SECONDS
    threshold = config.SLOW_EXFIL_THRESHOLD_BYTES

    uploads: dict[HostPair, list[_Upload]] = defaultdict(list)
    for flow in ctx.flows:
        upload = _find_upload(flow)
        if upload:
            uploads[upload.pair].append(upload)

    candidates = {pair for pair, items in uploads.items() if sum(item.sent for item in items) >= threshold}
    # Paketler yalnız aday varsa yeniden dolaşılır; sıradan kayıtlarda aday yoktur.
    fast_pairs = _find_fast_pairs(ctx.packets, candidates) if candidates else set()

    for pair, items in uploads.items():
        if pair not in candidates or pair in fast_pairs:
            continue
        src_ip, dst_ip = pair
        for left, right in slide_count_windows(items, time_window, threshold, lambda item: item.sent):
            window = items[left:right]
            sent, received = sum(item.sent for item in window), sum(item.received for item in window)
            first_seen, last_seen = window[0].epoch_time, max(item.last_seen for item in window)
            findings.append(
                ThreatFinding(
                    rule_id="SEC-SLOW-EXFIL-001",
                    title="Uzun Süreye Yayılmış Veri Sızdırma Şüphesi",
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"{src_ip} adresi {dst_ip} dış adresine {(last_seen - first_seen) / 60:.0f} dakikaya yayılan "
                        f"{len(window)} bağlantıyla {sent / 1024 ** 2:.1f} MB gönderdi, karşılığında yalnız "
                        f"{received / 1024 ** 2:.1f} MB aldı. Yavaş veri sızdırma olabilir; yedekleme ve bulut "
                        "eşitlemesi de aynı izi bırakır."
                    ),
                    evidence={
                        "total_bytes": sent,
                        "total_received_bytes": received,
                        "connection_count": len(window),
                        "sampled_ports": sorted({item.port for item in window})[:10],
                        "time_window_seconds": time_window,
                        "first_seen_epoch": first_seen,
                        "last_seen_epoch": last_seen,
                    },
                    source=src_ip,
                    destination=dst_ip,
                    timestamp=first_seen,
                )
            )

    logger.info("Yavaş veri sızdırma kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
