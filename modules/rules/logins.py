# modules/rules/logins.py
"""Yoğun oturum denemesi kuralı: SEC-LOGIN-BURST-001."""
import logging
from collections import defaultdict
from statistics import median
from typing import Final

import config
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow
from modules.rules.windows import slide_count_windows

logger = logging.getLogger(__name__)

_SERVICE_NAMES: Final[dict[int, str]] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
}


def detect_login_bursts(ctx: DetectionContext) -> list[ThreatFinding]:
    """Bir oturum açma servisine kısa sürede kurulan çok sayıda bağlantıyı tespit eder.

    SEC-FAILED-TCP-001'den FARKI: o kural YANITSIZ bağlantıları sayar. Parola
    denemesinde ise servis her bağlantıyı kabul eder, reddedilen paroladır;
    bağlantıların hepsi TCP açısından başarılı görünür.

    Parolanın denendiği ya da tuttuğu paket başlıklarından bilinemez (RDP ve SSH
    şifrelidir). Bu yüzden önem MEDIUM'dur ve metin kesin konuşmaz: sık bağlanan
    bir yönetim betiği de aynı izi bırakır.
    """
    logger.info("Yoğun oturum denemesi kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.LOGIN_BURST_TIME_WINDOW_SECONDS

    services: dict[tuple[str, str, int], list[Flow]] = defaultdict(list)
    for flow in ctx.flows:
        if flow.established and flow.dst_port in config.LOGIN_BURST_PORTS:
            services[flow.src_ip, flow.dst_ip, flow.dst_port].append(flow)

    for (src_ip, dst_ip, dst_port), flows in services.items():
        for left, right in slide_count_windows(flows, time_window, config.LOGIN_BURST_CONNECTION_THRESHOLD):
            window = flows[left:right]
            service = _SERVICE_NAMES.get(dst_port, "oturum")
            findings.append(
                ThreatFinding(
                    rule_id="SEC-LOGIN-BURST-001",
                    title="Yoğun Oturum Açma Denemesi Tespiti",
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"{src_ip}, {dst_ip} adresindeki {service} servisine (port {dst_port}) {time_window} "
                        f"saniye içinde {len(window)} bağlantı kurdu. Parola denemesi olabilir; denemelerin "
                        "sonucu ağ kaydından anlaşılamaz."
                    ),
                    evidence={
                        "connection_count": len(window),
                        "target_port": dst_port,
                        "time_window_seconds": time_window,
                        "median_duration_seconds": round(median(flow.duration for flow in window), 1),
                        "median_sent_bytes": round(median(flow.sent_bytes for flow in window)),
                        "median_received_bytes": round(median(flow.received_bytes for flow in window)),
                        "first_seen_epoch": window[0].first_seen,
                        "last_seen_epoch": window[-1].first_seen,
                    },
                    source=src_ip,
                    destination=dst_ip,
                    timestamp=window[0].first_seen,
                )
            )

    logger.info("Yoğun oturum denemesi kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
