# modules/threat_detector.py
"""
Automated PCAP Forensic Analysis Tool - Threat Detector Engine
Kural tabanlı tehdit tespit motoru. Kuralların kendisi `modules/rules/` altındadır.
"""

import logging
from collections.abc import Iterable

from modules.models import GeneralStatistics, PacketInfo, RuleFailure, ThreatFinding
from modules.rules import RULES
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)


class ThreatDetector:
    """Paket akışını analiz ederek adli bilişim bulguları üreten kural motoru."""

    def __init__(self, statistics: GeneralStatistics | None = None) -> None:
        self.statistics = statistics
        # detect() sonrasında dolar; çöken kuralların raporlara yazılması için.
        self.failed_rules: list[RuleFailure] = []

    def detect(self, packets: Iterable[PacketInfo]) -> list[ThreatFinding]:
        """Verilen paket akışı üzerinde tüm tehdit tespit kurallarını çalıştırır."""
        findings: list[ThreatFinding] = []
        self.failed_rules = []

        # Jeneratör/iteratör tipindeki girdiler listeye alınır: kurallar paket
        # listesini birden çok kez dolaşır, tek seferlik bir iteratör ilk
        # kuraldan sonra tükenmiş olurdu.
        #
        # Girdi ZATEN bir liste ise kopyalanmaz. `list(...)` içeriği değil
        # yalnızca işaretçileri kopyalar, ama bu bile paket başına 8 bayttır:
        # main.py'nin verdiği 10 milyon paketlik listede sırf bu kopya 80 MB
        # eder ve o sırada iki liste birden bellekte durur. PacketInfo frozen
        # olduğundan paylaşılan liste üzerinde çalışmak güvenlidir.
        packet_list = packets if isinstance(packets, list) else list(packets)
        if not packet_list:
            logger.info("Tehdit tespiti için paket bulunamadı (boş liste).")
            return findings

        logger.info("Tehdit tespit motoru başlatılıyor. Paket sayısı: %d", len(packet_list))

        ctx = DetectionContext(packet_list)

        for rule in RULES:
            # Tek bir kuralın hatası daha önce bütün analizi bitiriyor, diğer
            # kuralların bulguları dahil HİÇ rapor çıkmıyordu.
            try:
                findings.extend(rule(ctx))
            except MemoryError:
                # Kurala özgü değildir; sonraki kurallar da aynı yerde düşerdi.
                raise
            except Exception as exc:
                logger.exception("%s kuralı çalışırken hata verdi; diğer kurallar sürüyor.", rule.__name__)
                self.failed_rules.append(RuleFailure(rule.__name__, type(exc).__name__))

        logger.info("Tehdit tespiti tamamlandı. Toplam %d bulgu üretildi.", len(findings))
        return findings
