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
from collections import Counter
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from time import perf_counter
from typing import Final

import config
from modules.intel_findings import build_intel_findings
from modules.models import (
    AnalysisDetails,
    GeneralStatistics,
    IntelCoverage,
    IntelSkipReason,
    PacketInfo,
    RuleFailure,
    ThreatFinding,
)
from modules.parser import PCAPParser
from modules.risk import SEVERITY_PRIORITY
from modules.statistics import build_general_statistics
from modules.threat_detector import ThreatDetector
from modules.threat_intel import (
    NormalizedIOCResult,
    ProviderErrorCode,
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


def analyze(
    source_file: Path, *, use_intel: bool = True, intel_limit: int | None = None
) -> AnalysisResult:
    """Bir PCAP/PCAPNG dosyasını okuyup analiz eder; seçenekler `analyze_packets` ile aynıdır.

    Raises:
        FileNotFoundError, ValueError, RuntimeError: Dosya okunamazsa
            (bkz. PCAPParser.parse).
    """
    start_time = perf_counter()
    pcap_parser = PCAPParser(source_file)
    packets = pcap_parser.parse()
    result = analyze_packets(
        packets,
        capture_notes=pcap_parser.capture_notes,
        duplicate_packets=pcap_parser.duplicate_packets,
        use_intel=use_intel,
        intel_limit=intel_limit,
    )
    return replace(result, duration_seconds=perf_counter() - start_time)


def analyze_packets(
    packets: list[PacketInfo],
    *,
    capture_notes: Sequence[str] = (),
    duplicate_packets: int = 0,
    use_intel: bool = True,
    intel_limit: int | None = None,
) -> AnalysisResult:
    """Ayrıştırılmış paketleri analiz eder; paketlerin nereden geldiğini bilmez.

    Args:
        capture_notes: Delilin eksik okunduğunu bildiren notlar; raporlara taşınır.
        duplicate_packets: Kayıtta ikinci kez bulunduğu için `packets`e alınmayan paket sayısı.
        use_intel: False ise hiçbir IP dış sağlayıcıya gönderilmez.
        intel_limit: Sorgulanacak azami IP sayısı; verilmezse
            `config.THREAT_INTEL_MAX_IPS`.
    """
    start_time = perf_counter()
    settings = config.current_settings()
    changed_settings = config.changed_settings(settings)
    if intel_limit is not None:
        settings["THREAT_INTEL_MAX_IPS"] = intel_limit

    statistics = build_general_statistics(packets)
    statistics.capture_notes = list(capture_notes)
    statistics.duplicate_packets = duplicate_packets

    detector = ThreatDetector(statistics)
    findings = detector.detect(packets)
    statistics.top_connections = detector.top_connections
    failed_rules = list(detector.failed_rules)

    threat_intel, intel_coverage = _query_threat_intel(
        packets,
        findings,
        use_intel=use_intel,
        max_ips=settings["THREAT_INTEL_MAX_IPS"],
    )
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
        details=AnalysisDetails(
            failed_rules=tuple(failed_rules), intel=intel_coverage, settings=settings,
            changed_settings=changed_settings,
        ),
    )


def _public_ip_bytes(packets: list[PacketInfo]) -> dict[str, int]:
    """Paketlerdeki her genel IP -> taşıdığı toplam bayt."""
    totals: dict[str, int] = {}
    for packet in packets:
        for ip in (packet.src_ip, packet.dst_ip):
            if ip is not None:
                totals[ip] = totals.get(ip, 0) + packet.length

    public = {ip: total for ip, total in totals.items() if _is_public_ip(ip)}
    if len(public) < len(totals):
        logger.info(
            "Threat Intelligence: %d private/rezerve IP sorgu dışında bırakıldı "
            "(dış TI sağlayıcıları için anlamlı değil).",
            len(totals) - len(public),
        )
    return public


def _prioritize_ips(ip_bytes: dict[str, int], findings: Sequence[ThreatFinding]) -> list[str]:
    """IP'leri sorgulanma önceliğine göre sıralar.

    Önce bir bulgunun kaynağı/hedefi olanlar (en önemli bulgu başta), sonra en
    çok bayt taşıyanlar. Sahte kaynaklı bir flood'un adresleri bulguda kaynak
    olarak geçmez ve birkaç küçük paket taşır; sona düşerler, böylece saldırgan
    gerçek adresini binlerce sahte adresin arkasına saklayamaz.
    """
    severity_rank: dict[str, int] = {}
    for finding in findings:
        rank = SEVERITY_PRIORITY[finding.severity]
        for ip in (finding.source, finding.destination):
            if ip is not None:
                severity_rank[ip] = min(severity_rank.get(ip, rank), rank)

    # IP metni son ölçüttür: aynı capture her çalıştırmada aynı IP'leri sorgular.
    no_finding = len(SEVERITY_PRIORITY)
    return sorted(ip_bytes, key=lambda ip: (severity_rank.get(ip, no_finding), -ip_bytes[ip], ip))


def _query_threat_intel(
    packets: list[PacketInfo],
    findings: Sequence[ThreatFinding],
    *,
    use_intel: bool,
    max_ips: int,
) -> tuple[dict[str, list[NormalizedIOCResult]], IntelCoverage]:
    """Genel IP'leri öncelik sırasıyla, sayı ve süre sınırı içinde paralel sorgular."""
    ip_bytes = _public_ip_bytes(packets)
    total = len(ip_bytes)

    if not use_intel:
        logger.info("Threat Intelligence kapalı; dışarıya hiçbir IP gönderilmedi.")
        return {}, _coverage(total, 0, {IntelSkipReason.DISABLED: total})
    if not ip_bytes:
        return {}, _coverage(0, 0, {})

    selected = _prioritize_ips(ip_bytes, findings)[:max_ips]
    skipped = Counter({IntelSkipReason.IP_LIMIT: total - len(selected)})
    results: dict[str, list[NormalizedIOCResult]] = {}

    # Session bir context manager içinde açılır: bir sağlayıcı sorgusu
    # beklenmedik bir hata fırlatsa dahi bağlantı havuzu kapatılır.
    # (Önceki sürümde `session.close()` düz bir satırdı ve bu blokta
    # oluşan herhangi bir istisnada hiç çalışmıyor, soketler process
    # sonuna kadar açık kalıyordu.)
    with build_default_session() as session:
        service = ThreatIntelService(build_default_providers(session))
        if not service.has_configured_provider():
            logger.warning("Threat Intelligence: hiçbir sağlayıcının API anahtarı yok, sorgu yapılmadı.")
            return {}, _coverage(total, 0, {IntelSkipReason.NO_API_KEY: total})

        deadline = perf_counter() + config.THREAT_INTEL_TIME_BUDGET_SECONDS

        def query(ip: str) -> list[NormalizedIOCResult] | IntelSkipReason:
            if perf_counter() >= deadline:
                return IntelSkipReason.TIME_BUDGET
            if not service.can_query():
                return IntelSkipReason.QUOTA
            ip_results = service.enrich(ip)
            # Bütün sağlayıcılar kotayla reddettiyse IP sorgulanmış sayılmaz.
            if ip_results and all(
                r.provider_error_code is ProviderErrorCode.RATE_LIMITED for r in ip_results
            ):
                return IntelSkipReason.QUOTA
            return ip_results

        with ThreadPoolExecutor(max_workers=min(MAX_THREAT_INTEL_WORKERS, len(selected))) as executor:
            # strict=True: executor.map girdiyle birebir aynı sayıda sonuç
            # üretmeli; üretmiyorsa IP'ler sonuçlarla kayar ve yanlış IP'ye
            # yanlış TI verisi eşlenir. Sessizce kısalmaktansa hata versin.
            for ip, outcome in zip(selected, executor.map(query, selected), strict=True):
                if isinstance(outcome, IntelSkipReason):
                    skipped[outcome] += 1
                else:
                    results[ip] = outcome

        rate_limited = service.rate_limited_providers

    logger.info("Threat Intelligence: %d genel IP'den %d tanesi sorgulandı.", total, len(results))
    # Çıktılar öncelik sırasını değil, okuyanın arayacağı IP sırasını izler.
    return dict(sorted(results.items())), _coverage(total, len(results), skipped, rate_limited)


def _coverage(
    total: int,
    queried: int,
    skipped: Mapping[IntelSkipReason, int],
    rate_limited_providers: Sequence[str] = (),
) -> IntelCoverage:
    return IntelCoverage(
        public_ip_count=total,
        queried_ip_count=queried,
        skipped=tuple((reason, skipped[reason]) for reason in IntelSkipReason if skipped.get(reason)),
        rate_limited_providers=tuple(rate_limited_providers),
    )
