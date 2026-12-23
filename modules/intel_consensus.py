# modules/intel_consensus.py
"""
Automated PCAP Forensic Analysis Tool - Threat Intelligence uzlaşısı.

IP başına sağlayıcı sonuçlarını tek bir etikete indirger. Hesap YALNIZCA
burada yapılır; HTML, PDF, JSON, CSV ve `intel_findings.py` aynı sonucu
kullanır. Kendi hesabını yapan bir çıktı, aynı IP için HTML'de "KISMİ TEMİZ",
PDF'te "TEMİZ" yazan iki adli belge üretebilirdi.
"""
from dataclasses import dataclass
from typing import Final

from modules.threat_intel import NormalizedIOCResult


@dataclass(frozen=True, slots=True)
class ThreatIntelSummary:
    """Bir IP için sağlayıcı sonuçlarının rapora hazır özeti."""

    ip: str
    results: list[NormalizedIOCResult]
    total_providers: int
    answered_providers: int
    malicious_providers: int
    consensus_label: str
    consensus_class: str
    consensus_detail: str


# IP başına TI uzlaşı etiketleri ve CİDDİYET SIRASI (en kaygı vericiden en
# masuma). Sıra burada, etiketlerin ÜRETİLDİĞİ yerde tanımlıdır.
#
# NEDEN: PDF export'u bu etiketlere göre sıralama yapıyor ve sırayı kendi
# içinde ayrı bir sözlükte tutuyordu. İki liste elle senkron tutulmak
# zorundaydı ve uyuşmazlık SESSİZDİ -- eşleşmeyen etiket `.get(label, 99)`
# ile en alta düşüyordu. Yani yeni bir bant eklenip PDF tarafı güncellenmezse
# (ki "ŞÜPHELİ" eklenirken tam bu risk yaşandı) o banttaki IP'ler, adli
# tablonun analistin en az okuduğu yerine, TEMİZ satırlarının bile altına
# sessizce inerdi. Tek tanım + bir test bu sınıfı ortadan kaldırır.
CONSENSUS_MALICIOUS: Final[str] = "ZARARLI"
CONSENSUS_CONFLICTING: Final[str] = "ÇELİŞKİLİ"
CONSENSUS_SUSPICIOUS: Final[str] = "ŞÜPHELİ"
CONSENSUS_PARTIAL_CLEAN: Final[str] = "KISMİ TEMİZ"
CONSENSUS_NO_DATA: Final[str] = "VERİ YOK"
CONSENSUS_CLEAN: Final[str] = "TEMİZ"

#: Etiketler ciddiyet sırasına göre; tüketiciler (ör. PDF tablosu) sıralamayı
#: bu demetten türetmeli, kendi kopyasını tutmamalıdır.
CONSENSUS_SEVERITY_ORDER: Final[tuple[str, ...]] = (
    CONSENSUS_MALICIOUS,
    CONSENSUS_CONFLICTING,
    CONSENSUS_SUSPICIOUS,
    CONSENSUS_PARTIAL_CLEAN,
    CONSENSUS_NO_DATA,
    CONSENSUS_CLEAN,
)


def summarize_threat_intel(
    threat_intel: dict[str, list[NormalizedIOCResult]],
) -> list[ThreatIntelSummary]:
    """IP başına sağlayıcı sonuçlarını, "cevap verememe"yi "temiz" saymayan
    bir uzlaşı (consensus) özetine dönüştürür.

    NEDEN PYTHON'DA, ŞABLONDA DEĞİL: Bu mantık daha önce şablonun içinde
    `selectattr` zincirleriyle yapılıyordu ve sessizce YANLIŞ bir sonuç
    üretiyordu:

        {% elif clean_count > 0 %} CONSENSUS: CLEAN

    Üç sağlayıcıdan ikisi zaman aşımına uğrayıp yalnızca biri "temiz" dediğinde
    bu dal çalışıyor ve rapor "0 / 3 sağlayıcı zararlı dedi — CONSENSUS: CLEAN"
    yazıyordu. Hâlbuki uzlaşı diye bir şey yoktu: üç sağlayıcının ikisi HİÇ OY
    KULLANAMAMIŞTI. `NormalizedIOCResult.is_malicious` üç durumludur ve `None`
    "sağlayıcı hüküm veremedi" demektir — asla "temiz" ile karıştırılmamalıdır
    (bkz. threat_intel.py). Bir IOC'yi yanlışlıkla temiz göstermek, adli bir
    raporda yapılabilecek en zararlı hatadır; payda da artık toplam sağlayıcı
    değil, YANIT VEREN sağlayıcı sayısıdır.
    """
    summaries: list[ThreatIntelSummary] = []

    for ip, results in threat_intel.items():
        total = len(results)
        answered = [r for r in results if r.is_malicious is not None]
        malicious = [r for r in answered if r.is_malicious is True]
        unanswered = total - len(answered)
        # Eşiği aşmadığı için "zararlı" denmeyen, ama sıfır da olmayan skorlar.
        # Bkz. aşağıdaki "ŞÜPHELİ" dalı.
        sub_threshold = [
            r
            for r in answered
            if r.is_malicious is False and r.raw_score is not None and r.raw_score > 0
        ]

        if not answered:
            label, css = CONSENSUS_NO_DATA, "INFO"
            detail = f"Hiçbir sağlayıcı hüküm veremedi ({total} sağlayıcı denendi)."
        elif len(malicious) == len(answered):
            label, css = CONSENSUS_MALICIOUS, "CRITICAL"
            detail = f"Yanıt veren {len(answered)} sağlayıcının tamamı zararlı dedi."
        elif malicious:
            label, css = CONSENSUS_CONFLICTING, "HIGH"
            detail = f"Yanıt veren {len(answered)} sağlayıcıdan {len(malicious)} tanesi zararlı dedi."
        elif sub_threshold:
            # Hiçbir sağlayıcı eşiği aşmadı ama en az biri SIFIR OLMAYAN bir
            # sinyal döndürdü (ör. VirusTotal'de 2 motor, AbuseIPDB'de 24).
            # Bunu "TEMİZ" yazmak, "3 sağlayıcının tamamı temiz dedi" gibi
            # veriyi AŞAN bir iddia olurdu: hiçbiri temiz demedi, hepsi zayıf
            # bir olumlu sinyal verdi. Eşikler (config.py) yanlış pozitifleri
            # elemek için var, kanıtı yok saymak için değil.
            label, css = CONSENSUS_SUSPICIOUS, "MEDIUM"
            signals = ", ".join(
                f"{r.source}: {r.raw_score}"
                for r in answered
                if r.raw_score is not None and r.raw_score > 0
            )
            detail = (
                f"Hiçbir sağlayıcı zararlı hükmü verecek eşiği aşmadı, ancak sıfır "
                f"olmayan sinyal var ({signals}). Eşik altı kaldığı için hüküm "
                f"verilmedi; ham skorlar aşağıdadır."
            )
        elif unanswered:
            label, css = CONSENSUS_PARTIAL_CLEAN, "MEDIUM"
            detail = (
                f"Yanıt veren {len(answered)} sağlayıcı temiz dedi, ancak {unanswered} "
                f"sağlayıcı hüküm veremedi — sonuç eksiktir."
            )
        else:
            label, css = CONSENSUS_CLEAN, "LOW"
            detail = f"{total} sağlayıcının tamamı yanıt verdi ve temiz dedi."

        summaries.append(
            ThreatIntelSummary(
                ip=ip,
                results=list(results),
                total_providers=total,
                answered_providers=len(answered),
                malicious_providers=len(malicious),
                consensus_label=label,
                consensus_class=css,
                consensus_detail=detail,
            )
        )

    return summaries
