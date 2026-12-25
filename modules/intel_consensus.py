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
# PDF bu sıraya göre dizer. Sıra orada ayrıca tutulsaydı yeni eklenen bir etiket sessizce en
# alta, TEMİZ satırlarının da altına düşerdi.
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
    """IP başına sağlayıcı sonuçlarını, "cevap verememe"yi "temiz" SAYMAYAN bir uzlaşıya çevirir.

    `is_malicious` üç durumludur; `None` "sağlayıcı hüküm veremedi" demektir. Üç sağlayıcıdan ikisi
    zaman aşımına uğrayıp biri "temiz" dediğinde rapor bir kez "CONSENSUS: CLEAN" yazmıştı. Bir
    IOC'yi yanlışlıkla temiz göstermek adli raporun en zararlı hatasıdır; payda bu yüzden bütün
    sağlayıcılar değil, YANIT VERENLERDİR.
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
            # bir olumlu sinyal verdi. Eşikler (config/) yanlış pozitifleri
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
