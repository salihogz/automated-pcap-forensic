# modules/rules/beaconing.py
"""Düzenli aralıklı bağlantı kuralı: SEC-BEACON-001."""
import logging
from collections import defaultdict
from itertools import pairwise
from statistics import median

import config
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow

logger = logging.getLogger(__name__)


def _start_times(flows: list[Flow]) -> list[float]:
    """Bağlantı anları; aynı anda açılan paralel bağlantılar tek an sayılır.

    Sayılmasaydı her seferinde iki bağlantı açan bir istemcinin aralıklarının
    yarısı sıfıra yakın çıkar, düzen görünmezdi.
    """
    times: list[float] = []
    for flow in flows:
        if not times or flow.first_seen - times[-1] >= config.BEACON_PARALLEL_SECONDS:
            times.append(flow.first_seen)
    return times


def detect_beaconing(ctx: DetectionContext) -> list[ThreatFinding]:
    """Aynı dış servise düzenli aralıklarla kurulan bağlantıları tespit eder.

    Ele geçirilmiş makineler yönetim sunucusuna genellikle zamanlayıcıyla
    bağlanır. CTU-13'te Neris 64 ve 123, Murlo 61, Virut 300 saniyede bir.

    LOW önem bilinçlidir: güncelleme denetimi ve ölçüm servisleri de aynı izi
    bırakır (temiz bir kayıtta 330 saniyede bir bağlanan go-mpulse.net). Düzen
    tek başına zararlı demek değildir, analistin bakacağı bir adrestir.
    """
    logger.info("Düzenli bağlantı kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    services: dict[tuple[str, str, int], list[Flow]] = defaultdict(list)
    for flow in ctx.flows:
        if flow.established and is_external_host(flow.dst_ip):
            services[flow.src_ip, flow.dst_ip, flow.dst_port].append(flow)

    for (src_ip, dst_ip, dst_port), flows in services.items():
        times = _start_times(flows)
        if len(times) < config.BEACON_MIN_CONNECTIONS:
            continue

        intervals = [later - earlier for earlier, later in pairwise(times)]
        typical = median(intervals)
        if typical < config.BEACON_MIN_INTERVAL_SECONDS:
            continue

        # Ortalama ve standart sapma değil: makinenin uyuduğu tek bir uzun ara
        # ikisini de bozar, geri kalan kusursuz düzeni gizlerdi.
        tolerance = typical * config.BEACON_INTERVAL_TOLERANCE
        regular_ratio = sum(abs(interval - typical) <= tolerance for interval in intervals) / len(intervals)
        if regular_ratio < config.BEACON_MIN_REGULAR_RATIO:
            continue

        findings.append(
            ThreatFinding(
                rule_id="SEC-BEACON-001",
                title="Düzenli Aralıklı Bağlantı Tespiti",
                severity=ThreatSeverity.LOW,
                description=(
                    f"{src_ip}, {dst_ip} adresinin {dst_port} portuna yaklaşık {typical:.0f} saniyede bir "
                    f"bağlandı ({len(flows)} bağlantı). Zararlı yazılımın yönetim sunucusuna bağlanması "
                    "olabilir; güncelleme ve ölçüm servisleri de aynı düzeni gösterir."
                ),
                evidence={
                    "connection_count": len(flows),
                    "target_port": dst_port,
                    "median_interval_seconds": round(typical, 1),
                    "regular_interval_ratio": round(regular_ratio, 2),
                    "median_duration_seconds": round(median(flow.duration for flow in flows), 1),
                    "median_sent_bytes": round(median(flow.sent_bytes for flow in flows)),
                    "median_received_bytes": round(median(flow.received_bytes for flow in flows)),
                    "first_seen_epoch": times[0],
                    "last_seen_epoch": times[-1],
                },
                source=src_ip,
                destination=dst_ip,
                timestamp=times[0],
            )
        )

    logger.info("Düzenli bağlantı kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
