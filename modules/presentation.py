# modules/presentation.py
"""
Automated PCAP Forensic Analysis Tool - İnsan tarafından okunan sunum katmanı.

HTML ve PDF raporlarının ortak hazırlığı: zaman/bayt/kanıt biçimlendirme,
tekrar eden bulguları gruplama ve şablon alanlarını türetme. Makine çıktıları
(JSON/CSV) bunları KULLANMAZ; ham veri yazarlar, çünkü gruplanmış bir satırdan
tek tek olaylar geri getirilemez.
"""
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any, Final

import config
from modules.models import AnalysisDetails, GeneralStatistics, IntelSkipReason, ThreatFinding

# Bulgu (evidence) sözlüklerinde epoch/unix zaman damgası taşıdığı bilinen
# anahtarlar. Bu anahtarların değerleri, rapora yazılmadan önce insan
# tarafından okunabilir bir tarihe çevrilir. Yeni bir tespit kuralı evidence
# içine zaman damgası koyarsa, anahtarını buraya eklemesi yeterlidir.
#
# NOT: `first_seen_epoch`/`last_seen_epoch`, modules/rules/ altındaki
# kuralların (port/syn scan, SYN flood, ICMP flood, failed-TCP, DNS tunneling,
# exfiltration) fiilen ürettiği anahtarlardır. `ilk_gorulme`/`son_gorulme`
# ise yalnızca `group_recurring_findings()`'in tekrarlanan bulguları
# birleştirirken ürettiği anahtarlardır (bkz. o fonksiyon).
_EVIDENCE_TIME_KEYS: Final[frozenset[str]] = frozenset(
    {"first_seen_epoch", "last_seen_epoch", "ilk_gorulme", "son_gorulme"}
)

_EVIDENCE_LABELS: Final[dict[str, str]] = {
    "distinct_port_count": "Farklı Port Sayısı",
    "distinct_host_count": "Farklı Host Sayısı",
    "distinct_source_count": "Farklı Kaynak Sayısı",
    "distinct_query_count": "Farklı Sorgu Adı Sayısı",
    "sampled_hosts": "Örneklenen Hostlar",
    "sampled_sources": "Örneklenen Kaynaklar",
    "target_port": "Hedef Port",
    "reply_count": "Hedefin Yanıt Sayısı",
    "connection_count": "Bağlantı Sayısı",
    "median_interval_seconds": "Ortanca Aralık (sn)",
    "regular_interval_ratio": "Düzenli Aralık Oranı",
    "median_duration_seconds": "Ortanca Bağlantı Süresi (sn)",
    "median_sent_bytes": "Ortanca Giden Byte",
    "median_received_bytes": "Ortanca Gelen Byte",
    "provider_verdicts": "Sağlayıcı Hükümleri",
    "contacted_by": "İletişim Kuran Hostlar",
    "time_window_seconds": "Zaman Penceresi (sn)",
    "first_seen_epoch": "İlk Görülme",
    "last_seen_epoch": "Son Görülme",
    "sampled_ports": "Örneklenen Portlar",
    "total_packets_in_window": "Pencere İçindeki Paket Sayısı",
    "transport_protocols": "Taşıma Protokolleri",
    "packet_count": "Paket Sayısı",
    "failed_attempt_count": "Başarısız Deneme Sayısı",
    "sampled_target_ports": "Örneklenen Hedef Portlar",
    "base_domain": "Temel Alan Adı",
    "query_count": "Sorgu Sayısı",
    "suspicious_qtype_count": "Şüpheli Kayıt Tipi Sayısı",
    "sampled_queries": "Örneklenen Sorgular",
    "total_bytes": "Toplam Byte",
    "total_megabytes": "Toplam MB",
    "threshold_bytes": "Eşik (Byte)",
    "total_long_domains": "Uzun Alan Adı Sayısı",
    "total_dga_domains": "DGA Şüpheli Alan Adı Sayısı",
    "domains": "Alan Adları",
    "tekrar_sayisi": "Tekrar Sayısı",
    # "İlk/Son Görülme" (yukarıda) son pencerenin kendi sınırlarıdır; aynı ad
    # verilince gruplanmış satırda iki farklı "İlk Görülme" yan yana çıkıyordu.
    "ilk_gorulme": "İlk Tekrar",
    "son_gorulme": "Son Tekrar",
    # `domains` listesindeki kayıtların içindeki alanlar (bkz.
    # _format_evidence_record).
    "domain": "Alan Adı",
    "length": "Uzunluk",
    "label": "Etiket",
    "entropy": "Entropi",
    "src_ip": "Kaynak IP",
    "timestamp": "Zaman",
}


def _format_evidence_record(record: dict[str, Any]) -> str:
    """Kanıt listesindeki tek bir kaydı ("domains" öğesi) okunabilir metne çevirir."""
    parts = []
    for key, value in record.items():
        label = _EVIDENCE_LABELS.get(key, key)
        rendered = _format_timestamp_value(value) if key == "timestamp" else value
        parts.append(f"{label}: {rendered}")
    return " · ".join(parts)


def _format_evidence_value(value: Any) -> Any:
    """Kanıt değerini şablona hazır, insan tarafından okunabilir biçime getirir.

    Neden gerekli: kanıt sözlüğündeki bazı değerler LİSTEDİR (`domains`,
    `sampled_ports`, `sampled_queries`, `transport_protocols`). Şablon bunları
    doğrudan `{{ val }}` ile bastığında Jinja, Python'un `repr()` çıktısını
    yazıyordu; yani adli raporun "Kanıt" sütununda şuna benzer bir blok
    görünüyordu:

        [{'domain': 'j7r8af...example.com', 'length': 72, 'src_ip':
        '10.0.0.66', 'timestamp': 1772355840.0}, {'domain': ...

    Süslü parantezler, tırnaklar ve ham epoch sayıları raporu okuyan analist
    için gürültüdür; üstelik SEC-DGA-001/SEC-LONG-DOMAIN-001 bulgularında bu
    tek hücre yüzlerce satıra çıkıp tabloyu ezip geçiyordu. Burada listeler
    satır satır, sözlükler "Etiket: değer" çiftleri olarak yazılır; zaman
    damgaları da diğer kanıt alanlarıyla aynı biçime çevrilir.

    Satırlar "\\n" ile birleştirilir; şablondaki `.evidence-val` sınıfı
    `white-space: pre-line` ile bunları görsel satır sonlarına dönüştürür
    (HTML üretmek yerine düz metin döndürmek autoescape'i bozmamak için
    bilinçli bir tercihtir).
    """
    if isinstance(value, (list, tuple)):
        if not value:
            return "-"
        if all(isinstance(item, dict) for item in value):
            return "\n".join(_format_evidence_record(item) for item in value)
        # Port listesi gibi kısa sayılar tek satıra sığar; alt alta dizilince
        # tek bir bulgu raporda bir ekran boyu yer kaplıyordu.
        if all(isinstance(item, int) for item in value):
            return ", ".join(map(str, value))
        return "\n".join(str(item) for item in value)
    return value


def _format_timestamp_value(value: Any) -> str:
    """Epoch (float/int) veya datetime değerini 'YYYY-MM-DD HH:MM:SS UTC' biçimine çevirir.

    Ayrıştırılamayan/None değerler için ham HTML'e çirkin bir epoch float
    yazmak yerine güvenli bir varsayılan döner (Fail Soft: rapor üretimi
    tek bir bozuk zaman damgası yüzünden durmamalıdır).
    """
    if value is None:
        return "-"
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=UTC)
        return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    # Epoch 0, parser'ın OKUNAMAYAN zaman damgası için verdiği sentinel'dir
    # (bkz. parser._parse_single_packet). Olduğu gibi biçimlendirilirse rapor
    # "1970-01-01 00:00:00 UTC" yazar ve capture'da gerçekten o tarihte bir
    # olay varmış izlenimi verir -- adli bir belgede uydurma bir tarih,
    # eksik bir alandan daha zararlıdır. CSV export'u aynı değeri zaten boş
    # hücreye çeviriyordu (bkz. csv_exporter._epoch_to_iso); bu kontrol iki
    # çıktının aynı şeyi söylemesini sağlar.
    if isinstance(value, (int, float)) and not value:
        return "-"
    try:
        return datetime.fromtimestamp(float(value), tz=UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
    except (TypeError, ValueError, OSError, OverflowError):
        return str(value)


def _with_hostname(ip_or_endpoint: str | None, hostname_map: dict[str, str]) -> str | None:
    """Bir IP (veya 'IP:port' biçimindeki endpoint) değerini, DNS'te
    görülmüş bir hostname varsa "IP (hostname)" biçiminde zenginleştirir.

    Önce değerin TAMAMI aranır, ancak sonra ':' öncesindeki parçaya bakılır.
    Bu sıra IPv6 için zorunludur: bir IPv6 adresi (`2606:4700::1111`) baştan
    sona iki nokta içerir, dolayısıyla yalnızca ':' öncesine bakan eski
    davranış anahtarı `2606` sanıyor ve HİÇBİR IPv6 adresi için hostname
    bulamıyordu -- DNS'in AAAA yanıtından hostname öğrenilmiş olsa bile.
    Sonuç, aynı raporda IPv4 hostlarının "IP (hostname)", IPv6 hostlarının
    ise yalnızca "IP" olarak görünmesiydi.

    ':' öncesine düşülmesi, port taşıyan endpoint biçimi ('1.2.3.4:443')
    içindir; port bilgisi görüntüde korunur.
    """
    if not ip_or_endpoint:
        return ip_or_endpoint

    hostname = hostname_map.get(ip_or_endpoint) or hostname_map.get(
        ip_or_endpoint.split(":", 1)[0]
    )
    if not hostname:
        return ip_or_endpoint
    return f"{ip_or_endpoint} ({hostname})"


def format_bytes(num_bytes: float) -> str:
    """Byte cinsinden bir değeri KB/MB/GB gibi okunabilir birime çevirir.

    Döngü "TB" biriminde her koşulda döner; sondaki `raise` yalnızca bu
    değişmezi belgeler, çalışma zamanında erişilmez.
    """
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:,.2f} {unit}" if unit != "B" else f"{int(value):,} B"
        value /= 1024
    raise AssertionError("ulaşılamaz: döngü 'TB' biriminde her zaman döner")


# Aynı kural/kaynak/hedef altında AYRI olayları birbirinden ayıran kanıt alanları.
_GROUPING_EVIDENCE_KEYS: Final[tuple[str, ...]] = ("base_domain", "target_port")


def _finding_group_key(finding: ThreatFinding) -> tuple[Any, ...]:
    """Tekrar sayılacak bulguların ortak anahtarı.

    Yalnızca (kural, kaynak, hedef) kullanılırsa farklı olaylar birleşir ve
    satır sadece sonuncunun kanıtını gösterir: aynı hostun :80 ve :443'üne
    yapılan iki flood ya da iki ayrı alan adına kurulan DNS tünelinin biri
    rapordan kayboluyordu. Önem de anahtardadır; aksi halde HIGH bir tekrar
    CRITICAL olanın yerine geçebilirdi.
    """
    return (
        finding.rule_id,
        finding.source,
        finding.destination,
        finding.severity,
        *(finding.evidence.get(key) for key in _GROUPING_EVIDENCE_KEYS),
    )


def describe_failed_rules(details: AnalysisDetails) -> list[str]:
    """Çöken her kural için, raporu okuyana yönelik bir uyarı satırı üretir."""
    return [
        f"{failure.rule} çalışmadı ({failure.error_type}); aradığı davranış bu raporda "
        "YER ALMAZ, yokluğu temiz sayılmamalıdır."
        for failure in details.failed_rules
    ]


_INTEL_SKIP_LABELS: Final[dict[IntelSkipReason, str]] = {
    IntelSkipReason.DISABLED: "sorgu kapatıldı (--no-intel)",
    IntelSkipReason.NO_API_KEY: "API anahtarı yok",
    IntelSkipReason.IP_LIMIT: "IP sayısı sınırı",
    IntelSkipReason.TIME_BUDGET: "süre sınırı",
    IntelSkipReason.QUOTA: "sağlayıcı kotası doldu",
}


def describe_intel_coverage(details: AnalysisDetails) -> list[str]:
    """Kaç genel IP'nin sorgulandığını, kaçının neden sorgulanmadığını anlatır."""
    coverage = details.intel
    if coverage is None or coverage.public_ip_count == 0:
        return []

    lines = [
        f"Genel (public) IP: {coverage.public_ip_count}, sorgulanan: {coverage.queried_ip_count}, "
        f"sorgulanmayan: {coverage.skipped_ip_count}."
    ]
    if coverage.skipped:
        reasons = ", ".join(f"{_INTEL_SKIP_LABELS[reason]}: {count}" for reason, count in coverage.skipped)
        lines.append(f"Sorgulanmama nedeni: {reasons}. Sorgulanmayan IP'ler hakkında hüküm YOKTUR.")
    if coverage.rate_limited_providers:
        lines.append(
            f"Kotası dolan sağlayıcı: {', '.join(coverage.rate_limited_providers)}; "
            "kalan IP'ler ona sorulmadı."
        )
    return lines


def describe_settings(details: AnalysisDetails) -> list[tuple[str, str]]:
    """Kullanılan eşikleri (açıklama, değer) satırlarına çevirir."""
    return [
        (config.setting_label(name), ", ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value))
        for name, value in details.settings.items()
    ]


def format_risk_level(risk_level: str, details: AnalysisDetails) -> str:
    """Risk seviyesine, bir kural çöktüyse "analiz eksik" ibaresini ekler.

    Seviye yalnız üretilebilen bulgulardan hesaplanır; ibaresiz bir "TEMİZ",
    hiç bakılmamış bir davranışa bakılmış izlenimi verirdi.
    """
    return f"{risk_level} (analiz eksik)" if details.failed_rules else risk_level


def group_recurring_findings(findings: Sequence[ThreatFinding]) -> list[ThreatFinding]:
    """Aynı olaya ait (bkz. `_finding_group_key`) tekrar eden bulguları
    rapor GÖRÜNÜMÜNDE tek satıra indirger.

    Neden gerekli: Kayan pencere tabanlı kurallar (Port Scan ve benzerleri),
    bir saldırı/tarama devam ettiği sürece art arda bir çok ayrı ThreatFinding
    üretir (her biri kendi zaman penceresinin geçerli kanıtıdır). Bu, adli
    açıdan doğrudur ama aynı satırın onlarca kez tekrarlandığı bir raporu
    analist için okunaksız hale getirir.

    Saf fonksiyon: girdiyi değiştirmez, `dataclasses.replace` ile SADECE
    description/evidence alanlarını bu bulgu grubunu özetleyecek şekilde
    zenginleştirilmiş YENİ ThreatFinding nesneleri üretir; hiçbir orijinal
    alan icat edilmez veya silinmez (chain of custody korunur).

    ÖNEMLİ: Bu fonksiyonun çıktısı SADECE raporun "Tehdit Bulguları" tablosu
    için kullanılmalıdır. Risk skoru (`compute_risk_summary`) her zaman
    orijinal, gruplanmamış bulgu listesiyle hesaplanmalıdır; aksi halde 8
    ayrı tespit tek bir CRITICAL bulgu gibi görünüp risk skorunu yanlışlıkla
    düşürür.
    """
    groups: dict[tuple[Any, ...], list[ThreatFinding]] = defaultdict(list)
    order: list[tuple[Any, ...]] = []

    for finding in findings:
        key = _finding_group_key(finding)
        if key not in groups:
            order.append(key)
        groups[key].append(finding)

    result: list[ThreatFinding] = []
    for key in order:
        group = groups[key]
        if len(group) == 1:
            result.append(group[0])
            continue

        group_sorted = sorted(group, key=lambda f: f.timestamp or 0)
        representative = group_sorted[-1]
        first_seen = group_sorted[0].timestamp
        last_seen = group_sorted[-1].timestamp
        occurrence_count = len(group_sorted)

        merged_evidence = dict(representative.evidence)
        merged_evidence["tekrar_sayisi"] = occurrence_count
        merged_evidence["ilk_gorulme"] = first_seen
        merged_evidence["son_gorulme"] = last_seen

        merged_description = (
            f"{representative.description} Bu davranış aynı kaynak-hedef çifti "
            f"için {occurrence_count} ayrı zaman penceresinde tekrar tespit edildi "
            f"(ilk: {_format_timestamp_value(first_seen)}, "
            f"son: {_format_timestamp_value(last_seen)})."
        )

        result.append(
            replace(representative, description=merged_description, evidence=merged_evidence)
        )

    return result


def prepare_statistics_for_template(stats: GeneralStatistics) -> dict[str, Any]:
    """GeneralStatistics'i şablonun beklediği türetilmiş alanlarla zenginleştirir."""
    net = stats.network_protocol_distribution
    trans = stats.transport_protocol_distribution
    app = stats.application_protocol_distribution

    top_ip = stats.top_source_ips[0][0] if stats.top_source_ips else None
    top_ip_display = _with_hostname(top_ip, stats.ip_hostname_map) if top_ip else None

    return {
        **stats.to_dict(),
        "total_bytes_formatted": format_bytes(stats.total_bytes),
        "start_time_formatted": _format_timestamp_value(stats.first_packet_time),
        "end_time_formatted": _format_timestamp_value(stats.last_packet_time),
        "duration_formatted": f"{stats.capture_duration:.2f}s",
        "top_source_ip": top_ip_display,
        "ipv4_count": net.get("IPv4", 0),
        "ipv6_count": net.get("IPv6", 0),
        "tcp_count": trans.get("TCP", 0),
        "udp_count": trans.get("UDP", 0),
        "http_count": app.get("HTTP", 0),
        "dns_count": app.get("DNS", 0),
        # HTTPS trafiği iki farklı taşıma üzerinde koşar: TLS (TCP) ve QUIC
        # (UDP, HTTP/3). Kart yalnızca TLS'i gösterip "(HTTPS)" diye
        # etiketlendiğinde, QUIC'in ağırlıklı olduğu modern trafikte HTTPS
        # hacmi olduğundan az görünüyordu — ölçülen bir capture'da 233.136 TLS
        # yanında 3.353 QUIC paketi kartta hiç yer almıyordu.
        "tls_count": app.get("TLS", 0),
        "quic_count": app.get("QUIC", 0),
    }


def prepare_findings_for_template(
    findings: Sequence[ThreatFinding], hostname_map: dict[str, str] | None = None
) -> list[dict[str, Any]]:
    """ThreatFinding nesnelerini şablonun (report.html.j2) beklediği, insan
    tarafından okunabilir sunum alanlarıyla (formatted_timestamp, formatlanmış
    kanıt zaman damgaları, hostname zenginleştirmeli source/destination)
    zenginleştirilmiş salt-okunur dict listesine dönüştürür.

    Ham ThreatFinding/dataclass nesneleri bu dönüşümden ETKİLENMEZ; bu
    fonksiyon yalnızca View katmanı için ayrı bir temsil üretir (Presentation
    != Domain Model ayrımı).
    """
    hostname_map = hostname_map or {}
    rows: list[dict[str, Any]] = []
    for finding in findings:
        evidence = dict(finding.evidence)
        for key in _EVIDENCE_TIME_KEYS:
            if key in evidence:
                evidence[key] = _format_timestamp_value(evidence[key])

        evidence_display = [
            (_EVIDENCE_LABELS.get(k, k), _format_evidence_value(v))
            for k, v in evidence.items()
        ]

        rows.append(
            {
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity,
                "description": finding.description,
                "evidence": evidence,
                "evidence_display": evidence_display,
                "source": finding.source,
                "destination": finding.destination,
                "source_display": _with_hostname(finding.source, hostname_map),
                "destination_display": _with_hostname(finding.destination, hostname_map),
                "timestamp": finding.timestamp,
                "formatted_timestamp": _format_timestamp_value(finding.timestamp),
            }
        )
    return rows
