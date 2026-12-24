# modules/analysis.py
"""
Automated PCAP Forensic Analysis Tool - Analiz akışı.

Ayrıştırma sonrası adımları (istatistik, tespit, Threat Intelligence) sırasıyla
çalıştırıp tek bir `AnalysisResult` döndürür. Ekrana yazmaz, dosya oluşturmaz,
argüman okumaz ve hatayı yutmaz; bunlar çağıranın işidir. Akış daha önce
`main()`'in içindeydi ve komut satırı dışından (arayüz, canlı analiz)
çağrılamıyordu.
"""
import ipaddress
import logging
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from time import perf_counter
from typing import Final

from modules.intel_findings import build_intel_findings
from modules.models import AnalysisDetails, GeneralStatistics, PacketInfo, RuleFailure, ThreatFinding
from modules.parser import PCAPParser
from modules.statistics import build_general_statistics
from modules.threat_detector import ThreatDetector
from modules.threat_intel import (
    NormalizedIOCResult,
    ThreatIntelService,
    build_default_providers,
    build_default_session,
)

logger = logging.getLogger(__name__)

# Paralel Threat Intelligence sorgusu için üst sınır. Sağlayıcıların ücretsiz
# katmanları oran sınırlıdır (ör. VirusTotal: dakikada 4 istek); worker sayısını
# artırmak sorguyu hızlandırmaz, yalnızca 429 yanıtlarını çoğaltır.
MAX_THREAT_INTEL_WORKERS: Final[int] = 10


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Bir analizin bütün çıktısı; rapor üreten her katman bunu tüketir."""

    packets: list[PacketInfo]
    statistics: GeneralStatistics
    findings: list[ThreatFinding]
    threat_intel: dict[str, list[NormalizedIOCResult]]
    duration_seconds: float
    details: AnalysisDetails


def _is_public_ip(ip_str: str) -> bool:
    """IP, dış Threat Intel sağlayıcılarına sorgulamaya değer (genel/routable) mi?

    Private (RFC1918), loopback, link-local, multicast ve diğer reserved
    aralıklar dış TI servisleri için anlamlı bir sonuç üretmez: bazı
    sağlayıcılar bunları HTTP 400 ile reddeder (bkz. OTX), bazıları ise
    "veri yok" durumunu sessizce "temiz" ile karıştırılabilecek bir sonuca
    çevirir. İkisi de raporu ya gereksiz hata satırlarıyla ya da yanıltıcı
    "BAŞARILI/CLEAN" satırlarıyla kirletir. Bu yüzden private IP'ler dış
    sorgudan tamamen hariç tutulur; iç ağ analizi zaten Threat Detector
    kurallarının (port scan vb.) sorumluluğundadır.
    """
    try:
        address = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # `is_global` multicast adresleri için True döner (224.0.0.251 mDNS,
    # 239.255.255.250 SSDP, 224.0.0.252 LLMNR, ff02::fb ...). Bu adresler
    # neredeyse her yerel ağ capture'ında bulunduğu için, ayrıca elenmezlerse
    # her analizde onlarca anlamsız TI sorgusu yapılır -- VirusTotal'ın ücretsiz
    # kotası günde 500 istek olduğundan bu, gerçek IP'ler için kalan kotayı
    # tüketir. Multicast bir hedef host değil, bir dağıtım grubudur; dış TI
    # sağlayıcılarında karşılığı yoktur.
    return address.is_global and not address.is_multicast


def analyze(source_file: Path, *, use_intel: bool = True) -> AnalysisResult:
    """Bir PCAP/PCAPNG dosyasını okuyup analiz eder.

    Raises:
        FileNotFoundError, ValueError, RuntimeError: Dosya okunamazsa
            (bkz. PCAPParser.parse).
    """
    start_time = perf_counter()
    pcap_parser = PCAPParser(source_file)
    packets = pcap_parser.parse()
    result = analyze_packets(packets, capture_notes=pcap_parser.capture_notes, use_intel=use_intel)
    return replace(result, duration_seconds=perf_counter() - start_time)


def analyze_packets(
    packets: list[PacketInfo], *, capture_notes: Sequence[str] = (), use_intel: bool = True
) -> AnalysisResult:
    """Ayrıştırılmış paketleri analiz eder; paketlerin nereden geldiğini bilmez.

    Args:
        capture_notes: Delilin eksik okunduğunu bildiren notlar; raporlara taşınır.
        use_intel: False ise hiçbir IP dış sağlayıcıya gönderilmez.
    """
    start_time = perf_counter()

    statistics = build_general_statistics(packets)
    statistics.capture_notes = list(capture_notes)

    detector = ThreatDetector(statistics)
    findings = detector.detect(packets)
    failed_rules = list(detector.failed_rules)

    threat_intel = _query_threat_intel(packets, use_intel=use_intel)
    # Tespit kurallarıyla aynı yalıtım: buradaki bir hata, tamamlanmış yerel
    # analizi ve alınmış sağlayıcı yanıtlarını çöpe atmamalı.
    try:
        findings.extend(build_intel_findings(threat_intel, packets))
    except MemoryError:
        raise
    except Exception as exc:
        logger.exception("Threat Intelligence bulguları üretilemedi.")
        failed_rules.append(RuleFailure(build_intel_findings.__name__, type(exc).__name__))

    return AnalysisResult(
        packets=packets,
        statistics=statistics,
        findings=findings,
        threat_intel=threat_intel,
        duration_seconds=perf_counter() - start_time,
        details=AnalysisDetails(failed_rules=tuple(failed_rules)),
    )


def _query_threat_intel(
    packets: list[PacketInfo], *, use_intel: bool
) -> dict[str, list[NormalizedIOCResult]]:
    """Paketlerdeki genel IP'leri paralel sorgular; IP -> sağlayıcı sonuçları döndürür."""
    unique_ips = {
        ip
        for packet in packets
        for ip in (packet.src_ip, packet.dst_ip)
        if ip is not None
    }
    public_ips = sorted(ip for ip in unique_ips if _is_public_ip(ip))
    skipped_ip_count = len(unique_ips) - len(public_ips)
    if skipped_ip_count:
        logger.info(
            "Threat Intelligence: %d private/rezerve IP sorgu dışında bırakıldı "
            "(dış TI sağlayıcıları için anlamlı değil).",
            skipped_ip_count,
        )

    if not use_intel:
        logger.info("Threat Intelligence --no-intel ile kapatıldı; dışarıya hiçbir IP gönderilmedi.")
        return {}
    if not public_ips:
        return {}

    # Session bir context manager içinde açılır: bir sağlayıcı sorgusu
    # beklenmedik bir hata fırlatsa dahi bağlantı havuzu kapatılır.
    # (Önceki sürümde `session.close()` düz bir satırdı ve bu blokta
    # oluşan herhangi bir istisnada hiç çalışmıyor, soketler process
    # sonuna kadar açık kalıyordu.)
    with build_default_session() as session:
        service = ThreatIntelService(build_default_providers(session))
        max_workers = min(MAX_THREAT_INTEL_WORKERS, len(public_ips))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # strict=True: executor.map girdiyle birebir aynı sayıda sonuç
            # üretmeli; üretmiyorsa IP'ler sonuçlarla kayar ve yanlış IP'ye
            # yanlış TI verisi eşlenir. Sessizce kısalmaktansa hata versin.
            results = dict(zip(public_ips, executor.map(service.enrich, public_ips), strict=True))

    logger.info("Threat Intelligence sorgulanan benzersiz IP sayısı: %d", len(results))
    return results
