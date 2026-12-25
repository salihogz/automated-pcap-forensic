# modules/risk.py
"""
Automated PCAP Forensic Analysis Tool - Risk skoru ve önem sıralaması.

Yalnızca "bulgu listesi -> risk özeti" hesabını taşır; saf fonksiyonlardır,
yan etkileri yoktur. HTML raporu ile JSON/PDF çıktıları aynı hesabı buradan
alır: aynı capture'ın iki çıktısının farklı risk seviyesi bildirmesi adli bir
kusurdur.
"""
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from modules.models import ThreatFinding, ThreatSeverity

# Ağırlıklar keyfi değildir: HIGH bir CRITICAL'e göre daha düşük etkiye
# sahiptir ancak birden fazla HIGH bulgusu birikince risk skoru orantılı
# şekilde yükselmelidir. Değerler, "5 LOW bulgu" ile "1 CRITICAL bulgu"
# arasında anlamlı bir ayrım yaratacak şekilde seçilmiştir.
_SEVERITY_WEIGHT: Final[dict[ThreatSeverity, int]] = {
    ThreatSeverity.INFO: 0,
    ThreatSeverity.LOW: 1,
    ThreatSeverity.MEDIUM: 5,
    ThreatSeverity.HIGH: 15,
    ThreatSeverity.CRITICAL: 30,
}

# (eşik_skoru, etiket, css_sınıfı) üçlüleri artan sırada. En yüksek eşiğe ulaşan
# etiket kazanır (bkz. compute_risk_summary).
#
# Sabitlenmiş sınır değerleri (testlerle korunuyor, API sözleşmesi sayılır):
# 0 -> TEMİZ, 4 -> DÜŞÜK, 5 -> ORTA, 14 -> ORTA, 15 -> YÜKSEK, 29 -> YÜKSEK,
# 30 -> KRİTİK.
#
# DÜŞÜK eşiği 4 DEĞİL 1'dir. Daha önce 4'tü ve bu, adli bir araçta kabul
# edilemez bir yanlış sonuç üretiyordu: 1, 2 veya 3 puanlık skorlar (yani
# 1-3 adet LOW bulgu) hiçbir eşiği karşılamadığı için "TEMİZ" kovasına
# düşüyordu. Rapor, bulgu tablosunda gerçek bulgular listelerken en üstte
# "Risk Seviyesi: TEMİZ" yazıyordu. Bir DFIR raporunda hatanın bu yönü
# (var olan bulguyu yok saymak) en tehlikeli olanıdır. 1'e çekmek, yukarıda
# sabitlenmiş sınırların hiçbirini değiştirmez -- 4 hâlâ DÜŞÜK, 5 hâlâ ORTA --
# yalnızca 1-3 aralığındaki boşluğu kapatır.
_RISK_THRESHOLDS: Final[tuple[tuple[int, str, str], ...]] = (
    (0, "TEMİZ", "clean"),
    (1, "DÜŞÜK", "low"),
    (5, "ORTA", "medium"),
    (15, "YÜKSEK", "high"),
    (30, "KRİTİK", "critical"),
)

# `risk_score` SINIRSIZ bir ağırlıklı toplamdır (7 HIGH = 105, 20 HIGH = 300);
# eşik tablosu bu ham değere göre kalibre edildiğinden ham değer asla
# ölçeklenmemeli veya kırpılmamalıdır. İlerleme çubuğunun genişliği ise
# `width: N%` olduğundan 0-100 aralığında bir değere ihtiyaç duyar.
_RISK_SCORE_DISPLAY_MAX: Final[int] = 100

# Çubuk, KRİTİK bandında eşiğin bu KATINA ulaşınca tamamen dolar
# (30 * 4 = 120 puan). Sınırsız bir skoru sonlu bir çubuğa sığdırmak için bir
# doyma noktası gerekir; 4 kat, "birkaç kritik bulgu" ile "capture baştan sona
# saldırı" durumlarını ayırt edecek kadar geniştir.
_CRITICAL_BAR_SATURATION_FACTOR: Final[int] = 4


def _compute_risk_bar_position(risk_score: int) -> int:
    """Ham risk skorunu ilerleme çubuğunun doluluk yüzdesine çevirir.

    NEDEN DÜZ `min(skor, 100)` DEĞİL: Çubuk eskiden skoru doğrudan yüzde
    olarak kullanıyordu ve bu, çubuğun RİSK SEVİYESİ ETİKETİYLE ÇELİŞMESİNE
    yol açıyordu. Tek bir CRITICAL bulgu 30 puan eder; rapor "Risk Seviyesi:
    KRİTİK" yazarken hemen altındaki çubuk %30 dolu -- yani gözle "düşük
    risk" -- görünüyordu. Ters uçta ise 20 HIGH (300 puan) ile 100 CRITICAL
    (3000 puan) çubukta ayırt edilemiyordu, ikisi de %100'e kırpılıyordu.
    Çubuk, adı "yüzde" olan ama hiçbir tanımlı büyüklüğü ölçmeyen bir
    göstergeydi.

    Bunun yerine çubuk artık SEVİYE BANDINI gösterir: TEMİZ dışındaki dört
    bandın (DÜŞÜK/ORTA/YÜKSEK/KRİTİK) her biri çubuğun %25'ini kaplar, band
    içinde skorla orantılı olarak ilerlenir. Böylece KRİTİK daima >= %75
    dolu görünür ve çubuk ile etiket asla çelişmez. KRİTİK bandı sınırsız
    olduğu için eşiğin `_CRITICAL_BAR_SATURATION_FACTOR` katında doyar.

    Ham `risk_score` bu dönüşümden ETKİLENMEZ; raporda olduğu gibi, sayı
    olarak gösterilmeye devam eder (kanıt kaybı olmaz).
    """
    if risk_score <= 0:
        return 0

    thresholds = [threshold for threshold, _label, _css in _RISK_THRESHOLDS]
    band_count = len(thresholds) - 1  # TEMİZ bandı çubukta yer kaplamaz
    band_width = _RISK_SCORE_DISPLAY_MAX / band_count

    # Skorun içine düştüğü bandı bul (1..band_count).
    band_index = 1
    for i in range(1, len(thresholds)):
        if risk_score >= thresholds[i]:
            band_index = i

    band_start = thresholds[band_index]
    if band_index < len(thresholds) - 1:
        band_end = thresholds[band_index + 1]
    else:
        # En üst (KRİTİK) band sınırsız; yapay bir doyma noktası kullanılır.
        band_end = band_start * _CRITICAL_BAR_SATURATION_FACTOR

    span = band_end - band_start
    progress = (risk_score - band_start) / span if span > 0 else 1.0
    progress = min(max(progress, 0.0), 1.0)

    position = (band_index - 1) * band_width + progress * band_width
    # Sıfırdan büyük her skor gözle görülür bir dolgu üretmeli; aksi halde
    # "DÜŞÜK" seviyesi tamamen boş bir çubukla, yani "TEMİZ" ile aynı
    # görünürdü.
    return max(1, min(round(position), _RISK_SCORE_DISPLAY_MAX))

# Öncelik sıralaması açıkça tanımlanmıştır; Enum sırası değişse dahi
# sıralama mantığı bozulmaz (CRITICAL > HIGH > MEDIUM > LOW > INFO).
SEVERITY_PRIORITY: Final[dict[ThreatSeverity, int]] = {
    ThreatSeverity.CRITICAL: 0,
    ThreatSeverity.HIGH: 1,
    ThreatSeverity.MEDIUM: 2,
    ThreatSeverity.LOW: 3,
    ThreatSeverity.INFO: 4,
}

SEVERITY_ORDER: Final[list[str]] = [
    ThreatSeverity.CRITICAL.value,
    ThreatSeverity.HIGH.value,
    ThreatSeverity.MEDIUM.value,
    ThreatSeverity.LOW.value,
    ThreatSeverity.INFO.value,
]


@dataclass(frozen=True, slots=True)
class RiskSummary:
    """Bulgu listesinden türetilen genel risk özeti."""

    total_findings: int
    severity_counts: dict[str, int]
    risk_score: int
    risk_level: str
    risk_class: str
    # İlerleme çubuğunun doluluk yüzdesi (0-100). Skorun kendisi DEĞİL,
    # skorun içine düştüğü risk BANDININ çubuktaki konumudur — bkz.
    # _compute_risk_bar_position. Yalnızca SUNUM içindir; karşılaştırma veya
    # eşik mantığında asla kullanılmamalıdır (onun için risk_score vardır).
    # Varsayılan değeri kasıtlı olarak yoktur: sessizce 0 genişlikli bir
    # çubuk üretmek yerine, eksik bırakılırsa kurulum anında hata versin.
    risk_score_normalized: int


# Aynı kural/kaynak/hedef altında AYRI olayları birbirinden ayıran kanıt alanları.
_EVENT_EVIDENCE_KEYS: Final[tuple[str, ...]] = ("base_domain", "target_port", "login_path")


def event_key(finding: ThreatFinding) -> tuple[Any, ...]:
    """Aynı olayın tekrarı sayılacak bulguların ortak anahtarı.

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
        *(finding.evidence.get(key) for key in _EVENT_EVIDENCE_KEYS),
    )


# Aynı taramanın üç ayrı izi: denenen port, yarım bağlantı ve yanıtsız SYN. Tek `nmap -sS`
# üçünden de puan alıp 35 (KRİTİK) ediyor, bir SSH parola denemesi ise 5'te kalıyordu.
_SCAN_RULES: Final[frozenset[str]] = frozenset({"SEC-PORT-SCAN-001", "SEC-SYN-SCAN-001", "SEC-FAILED-TCP-001"})


def _compute_score(findings: Sequence[ThreatFinding]) -> int:
    """Ayrı olayların ağırlık toplamı; bir kaynağın bir hedefi taraması tek olaydır.

    Taramada yalnız en ağır bulgunun puanı sayılır. Öteki bulgular raporda kalır:
    her biri taramanın başka bir özelliğini kanıtlar.
    """
    events: dict[tuple[Any, ...], int] = {}
    for finding in findings:
        is_scan = finding.rule_id in _SCAN_RULES
        key = ("scan", finding.source, finding.destination) if is_scan else event_key(finding)
        events[key] = max(events.get(key, 0), _SEVERITY_WEIGHT[finding.severity])
    return sum(events.values())


def compute_risk_summary(findings: Sequence[ThreatFinding]) -> RiskSummary:
    """Ağırlıklı risk skorunu ve severity dağılımını hesaplar.

    AYNI OLAY SKORA BİR KEZ GİRER (bkz. `event_key`). Pencereli kurallar süren
    bir saldırıda her pencere için ayrı bulgu üretir; hepsi toplanınca skor
    saldırının ağırlığını değil SÜRESİNİ ölçüyordu: tek kaynaktan gelen, saatler
    süren bir RDP denemesi 78 MEDIUM bulguyla 390 puan ederken tek pencerelik
    bir CRITICAL veri sızdırma 30 puandı. Bulgu sayıları ham kalır.

    Karmaşıklık: O(M) zaman, O(1) ek alan (M = bulgu sayısı; severity
    anahtar sayısı sabittir). Neden bu yaklaşım doğru: bulgu sayısı
    (tipik olarak < 10^3), analiz edilen paket sayısından (10^5-10^6)
    çok küçüktür; doğrusal tek geçiş hem optimal hem de en basit çözümdür
    (KISS). Ağırlıklı toplam, sadece bulgu *sayısını* değil önem
    derecesini de yansıtan, sezgisel ve genişletilebilir bir skorlama
    sağlar (yeni bir severity seviyesi eklemek yalnızca _SEVERITY_WEIGHT
    sözlüğüne bir satır eklemeyi gerektirir; OCP'ye uygundur).
    """
    severity_counts: dict[str, int] = {s.value: 0 for s in ThreatSeverity}
    for finding in findings:
        severity_counts[finding.severity.value] += 1
    risk_score = _compute_score(findings)

    risk_level = _RISK_THRESHOLDS[0][1]
    risk_class = _RISK_THRESHOLDS[0][2]

    for threshold, label, css_class in reversed(_RISK_THRESHOLDS):
        if risk_score >= threshold:
            risk_level = label
            risk_class = css_class
            break

    return RiskSummary(
        total_findings=len(findings),
        severity_counts=severity_counts,
        risk_score=risk_score,
        risk_level=risk_level,
        risk_class=risk_class,
        risk_score_normalized=_compute_risk_bar_position(risk_score),
    )
