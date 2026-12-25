# modules/rules/amplification.py
"""Yansıtma/yükseltme saldırısı kuralı: SEC-AMPLIFICATION-001."""
import logging
from typing import Final

import config
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)

_SERVICE_NAMES: Final[dict[int, str]] = {
    17: "QOTD", 19: "CHARGEN", 53: "DNS", 111: "Portmap", 123: "NTP", 137: "NetBIOS", 161: "SNMP",
    389: "CLDAP", 1434: "MSSQL", 1900: "SSDP", 3283: "ARMS", 3702: "WS-Discovery", 5353: "mDNS",
    11211: "Memcached",
}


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

    for reflection in ctx.reflections:
        dst_ip, service_port, servers = reflection.victim, reflection.service_port, reflection.servers
        window = reflection.packets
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
                    "total_bytes": reflection.total_bytes,
                    "time_window_seconds": time_window,
                    "first_seen_epoch": window[0].epoch_time,
                    "last_seen_epoch": window[-1].epoch_time,
                    "sampled_sources": sorted(servers)[:10],
                },
                source="VARIOUS",
                destination=dst_ip,
                timestamp=window[0].epoch_time,
            )
        )

    logger.info("Yansıtma saldırısı kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
