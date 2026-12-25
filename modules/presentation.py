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
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Final

import config
from modules.app_layer.http import MAX_BODY, escape_text
from modules.models import AnalysisDetails, GeneralStatistics, IntelSkipReason, ThreatFinding
from modules.risk import event_key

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
    "established_count": "Kurulan Bağlantı Sayısı",
    "scan_types": "Tarama Türleri",
    "destination_names": "Hedefin Alan Adları",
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
    "total_received_bytes": "Karşılığında Alınan Byte",
    "threshold_bytes": "Eşik (Byte)",
    "total_long_domains": "Uzun Alan Adı Sayısı",
    "total_dga_domains": "DGA Şüpheli Alan Adı Sayısı",
    "unanswered_host_count": "Yanıtsız Host Sayısı",
    "mismatched_reply_count": "İstekle Uyuşmayan Yanıt Sayısı",
    "distinct_reply_size_count": "Farklı Yanıt Boyu Sayısı",
    "smallest_reply_bytes": "En Küçük Yanıt (Byte)",
    "largest_reply_bytes": "En Büyük Yanıt (Byte)",
    "service_sent_bytes": "Servisin Gönderdiği Byte",
    "reflector_port": "Yansıtıcı Port",
    "tcp_packet_types": "TCP Paket Türleri",
    "concurrent_connection_count": "Eşzamanlı Bağlantı Sayısı",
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
    "missing_domain_count": "Bulunamayan Farklı Alan Adı Sayısı",
    "nxdomain_reply_count": "\"Ad Bulunamadı\" Yanıt Sayısı",
    "resolved_domain_count": "Aynı Sürede Çözülen Alan Adı Sayısı",
    "rebind_count": "Genelden İç Adrese Dönüş Sayısı",
    "dns_server": "DNS Sunucusu",
    "public_ip": "Önceki Genel Adres",
    "sampled_inner_ips": "Örneklenen İç Adresler",
    "spoof_type": "Sahtecilik Türü",
    "distinct_client_count": "Farklı İstemci Sayısı",
    "inside_answer_count": "İç Ağ Adresi Verilen Sorgu Sayısı",
    "conflicting_query_count": "Çelişen Yanıt Alan Sorgu Sayısı",
    "first_answer": "İlk Gelen Yanıt",
    "second_answer": "Sonra Gelen Yanıt",
    "reply_gap_ms": "İki Yanıt Arası (ms)",
    "wrong_id_count": "Farklı Yanlış İşlem Numarası Sayısı",
    "claimed_name_count": "Üstlenilen Farklı Ad Sayısı",
    "reply_packet_count": "Yanıt Paketi Sayısı",
    "victim_count": "Yanıtlanan Makine Sayısı",
    "answer_ip": "Yanıtta Verilen Adres",
    "name_protocols": "Ad Protokolleri",
    "sampled_names": "Örneklenen Adlar",
    "attacker_mac": "Üstlenen Donanım Adresi",
    "forged_message_count": "Şüpheli ARP Mesajı Sayısı",
    "claimed_ip_count": "Üstlenilen IP Sayısı",
    "claimed_ips": "Üstlenilen IP Adresleri",
    "previous_macs": "Önceki Donanım Adresleri",
    "mac_change_count": "Donanım Adresi Değişim Sayısı",
    "contested_ip": "Çekişilen IP Adresi",
    "sampled_macs": "Örneklenen Donanım Adresleri",
    "advert_identity_count": "Farklı Yönlendirici Kimliği/Önek Sayısı",
    "rogue_router_count": "Çelişen Yönlendirici Sayısı",
    "conflicting_fields": "Çelişen Bilgiler",
    "rogue_mac": "Çelişen Yönlendiricinin Donanım Adresi",
    "rogue_prefixes": "Duyurduğu Ağ Önekleri",
    "rogue_dns_servers": "Duyurduğu DNS Sunucuları",
    "known_router": "Önceki Yönlendirici",
    "known_prefixes": "Öncekinin Ağ Önekleri",
    "known_dns_servers": "Öncekinin DNS Sunucuları",
    "rogue_server_count": "Çelişen Sunucu Sayısı",
    "offered_router": "Dağıttığı Ağ Geçidi",
    "route_gateways": "Statik Rotaların Ağ Geçidi",
    "proxy_urls": "Vekil Sunucu Ayarı (WPAD)",
    "offered_dns_servers": "Dağıttığı DNS Sunucuları",
    "known_dhcp_server": "Önceki DHCP Sunucusu",
    "known_dhcp_router": "Öncekinin Ağ Geçidi",
    "affected_client_count": "Etkilenen İstemci Sayısı",
    "distinct_mac_count": "Farklı Donanım Adresi Sayısı",
    "invalid_mac_count": "Gerçek Olamayacak Donanım Adresi Sayısı",
    "random_mac_count": "Rastgele Üretilmiş Donanım Adresi Sayısı",
    "request_count": "DHCP İsteği Sayısı",
    "offered_address_count": "Teklif Edilen Adres Sayısı",
    "relay_address": "Röle Adresi",
    "tls_versions": "TLS Sürümleri",
    "old_client_connection_count": "İstemcinin de Yeni Sürüm Önermediği Bağlantı Sayısı",
    "sampled_servers": "Örneklenen Sunucular",
    "invalid_date_count": "Süresi Geçersiz Sertifikalı Bağlantı Sayısı",
    "self_signed_count": "Kendinden İmzalı Sertifikalı Bağlantı Sayısı",
    "sampled_certificates": "Örneklenen Sertifikalar",
    "stratum_message_count": "Stratum Mesajı Sayısı",
    "pool_domains": "Madencilik Havuzları",
    "matched_names": "Eşleşen Adlar",
    "app_protocols": "Uygulama Protokolleri",
    "message_count": "Mesaj Sayısı",
    "answered_host_count": "Yanıt Görülen Host Sayısı",
    "tor_traces": "Tor İzleri",
    "usual_tor_ports": "Bilinen Tor Portları",
    "remote_tools": "Uzaktan Yönetim Programları",
    "tls_connection_count": "TLS Bağlantı Sayısı",
    "tool_names": "Araç Adları",
    "credential_places": "Giriş Bilgisinin Yeri",
    "sampled_packet_ids": "Örneklenen Paket Numaraları",
    "success_status_count": "2xx Yanıt Sayısı",
    "response_statuses": "Yanıt Kodları",
    "attack_techniques": "Görülen Teknikler",
    "web_hosts": "Web Sitesi Adları (Host)",
    "sampled_requests": "Örneklenen İstekler",
    "distinct_path_count": "Farklı Yol Sayısı",
    "missing_path_count": "Bulunamayan Farklı Yol Sayısı",
    "status_codes": "Yanıt Kodları",
    "sampled_paths": "Örneklenen Yollar",
    "attempt_count": "Deneme Sayısı",
    "login_path": "Giriş Yolu",
    "download_count": "İndirme Sayısı",
    "file_kinds": "Dosya Türleri",
    "sampled_file_names": "Örneklenen Dosya Adları",
    "requested_hosts": "İstenen Alan Adları (Host)",
    "declared_types": "Beyan Edilen Türler",
    "masked_suspicious_count": "Gizlenen Değerinde Özel Karakter Olan İstek Sayısı",
    "callback_connections": "Hedefin Geri Bağlandığı Adresler",
    "callback_dns_queries": "Hedefin Sorduğu Geri Bağlantı Adları",
    "requested_scripts": "İstenen Betikler",
    "distinct_user_count": "Farklı Kullanıcı Sayısı",
    "unknown_user_count": "Var Olmayan Kullanıcı Sayısı",
    "sampled_users": "Örneklenen Kullanıcılar",
    "later_success_users": "Sonradan Oturum Açan Kullanıcılar",
    "distinct_account_count": "Farklı Hesap Sayısı",
    "weak_ticket_count": "RC4 Şifreli Bilet Sayısı",
    "sampled_accounts": "Örneklenen Hesaplar",
    "smb1_client_count": "SMBv1 Konuşan İstemci Sayısı",
    "smb1_only_client_count": "Yalnız SMBv1 Sunan İstemci Sayısı",
    "remote_control_pipes": "Uzak Denetim Boruları",
    "remote_exec_files": "Yazılan ya da Açılan Araç Dosyaları",
    "affected_file_count": "Etkilenen Dosya Sayısı",
    "added_extensions": "Eklenen Uzantılar",
    "ransom_note_names": "Olası Fidye Notu Adları",
    "sampled_files": "Örneklenen Dosyalar",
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


def describe_failed_rules(details: AnalysisDetails) -> list[str]:
    """Çöken her kural için, raporu okuyana yönelik bir uyarı satırı üretir."""
    return [
        f"{failure.rule} çalışmadı ({failure.error_type}); aradığı davranış bu raporda "
        "YER ALMAZ, yokluğu temiz sayılmamalıdır."
        for failure in details.failed_rules
    ]


_MAX_CHANGED_NAMES: Final[int] = 5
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


def describe_partly_read(count: int) -> str:
    """Gövdesinin tamamı okunmayan HTTP istekleri; yoksa boş metin."""
    if not count:
        return ""
    return (
        f"{count:,} HTTP isteğinin gövdesi {MAX_BODY} bayttan uzundu; yalnız başı incelendi, "
        "saldırı izi kalan kısımda olabilir"
    )


def describe_settings(details: AnalysisDetails) -> list[tuple[str, str]]:
    """Kullanılan eşikleri (açıklama, değer) satırlarına çevirir; değiştirilenler işaretlidir."""
    def text(value: Any) -> str:
        return ", ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)

    return [
        (
            config.setting_label(name),
            f"{text(value)} (DEĞİŞTİRİLDİ, varsayılan: {text(details.changed_settings[name])})"
            if name in details.changed_settings else text(value),
        )
        for name, value in details.settings.items()
    ]


def describe_changed_settings(details: AnalysisDetails) -> str:
    """Raporun başında görünen uyarı; bütün eşikler varsayılansa boş metin."""
    if not details.changed_settings:
        return ""
    names = ", ".join(config.setting_label(name) for name in list(details.changed_settings)[:_MAX_CHANGED_NAMES])
    more = len(details.changed_settings) - _MAX_CHANGED_NAMES
    return (
        f"Varsayılandan farklı {len(details.changed_settings)} eşik kullanıldı: {names}"
        + (f" ve {more} tane daha" if more > 0 else "")
        + ". Sonuçlar varsayılan eşiklerle üretilmiş bir raporla doğrudan karşılaştırılamaz."
    )


def format_risk_level(risk_level: str, details: AnalysisDetails, capture_notes: Sequence[str] = ()) -> str:
    """Bir kural çöktüyse ya da kaydın bir kısmı okunamadıysa seviyeye "analiz eksik" ibaresini ekler.

    Seviye yalnız üretilebilen bulgulardan hesaplanır; ibaresiz bir "TEMİZ",
    hiç bakılmamış bir davranışa bakılmış izlenimi verirdi.
    """
    return f"{risk_level} (analiz eksik)" if details.failed_rules or capture_notes else risk_level


def group_recurring_findings(findings: Sequence[ThreatFinding]) -> list[ThreatFinding]:
    """Aynı olaya ait (bkz. `risk.event_key`) tekrar eden bulguları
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
    içindir. Makine çıktıları (JSON/CSV) her pencereyi ayrı yazar; risk skoru
    da ham listeden hesaplanır ve tekrarları kendisi ayıklar.
    """
    groups: dict[tuple[Any, ...], list[ThreatFinding]] = defaultdict(list)
    order: list[tuple[Any, ...]] = []

    for finding in findings:
        key = event_key(finding)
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


@dataclass(frozen=True, slots=True)
class ReportTable:
    """HTML ve PDF'in aynı başlık, not ve satırlarla bastığı düz tablo."""

    identifier: str
    title: str
    note: str
    header: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]


def _format_endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def build_traffic_tables(stats: GeneralStatistics) -> list[ReportTable]:
    """En büyük bağlantılar ve TLS ile gidilen adlar; boş olan tablo hiç üretilmez."""
    tables = []
    if stats.top_connections:
        tables.append(ReportTable(
            "top_connections", "En Büyük Bağlantılar",
            f"En çok veri taşıyan {len(stats.top_connections)} bağlantı. (*) işaretlide kayıt bağlantının "
            "başını görmedi ya da bağlantı UDP'dir; başlatan, ilk paketi görülen uçtur.",
            ("Protokol", "Başlatan", "Hedef", "Giden", "Gelen", "Paket", "Başlangıç", "Süre"),
            tuple(
                (
                    c.protocol, _format_endpoint(c.src_ip, c.src_port) + ("" if c.saw_start else " (*)"),
                    _format_endpoint(c.dst_ip, c.dst_port), format_bytes(c.sent_bytes),
                    format_bytes(c.received_bytes), f"{c.packets:,}", _format_timestamp_value(c.first_seen),
                    f"{c.duration:.1f} sn",
                )
                for c in stats.top_connections
            ),
        ))
    if stats.tls_sites:
        tables.append(ReportTable(
            "tls_sites", "TLS ile Bağlanılan Adlar",
            f"{stats.tls_site_count} farklı ad ve parmak izinden en çok bağlanılan {len(stats.tls_sites)} tanesi. "
            "Adı istemci yazar, doğrulanmamıştır. JA4 bağlanan programın kütüphanesini tanıtır; tek başına suç "
            "kanıtı değildir. QUIC (HTTP/3) bağlantıları bu tabloda yoktur.",
            ("Ad (SNI)", "JA4", "Bağlantı", "İstemci", "Sunucu"),
            tuple(
                (
                    escape_text(s.name) if s.name else "(ad yok)", s.ja4 or "—", f"{s.connections:,}",
                    f"{s.clients:,}", f"{s.servers:,}",
                )
                for s in stats.tls_sites
            ),
        ))
    return tables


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
