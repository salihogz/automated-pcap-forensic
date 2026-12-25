# modules/rules/sql_injection.py
"""SQL enjeksiyonu denemesi kuralı: SEC-SQLI-001."""
import logging
import re
from collections import Counter
from typing import Final

import config
from modules.app_layer.secret_masking import SQL_ATTACK
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.web_requests import (
    USER_AGENT,
    WebHit,
    WebRequest,
    group_hits,
    hit_evidence,
    is_prose,
    make_hit,
    make_masked_hit,
)

logger = logging.getLogger(__name__)

# Değerlerin çoğu burada elenir; aşağıdaki desenler yalnız kalanlarda çalışır.
_HINT: Final = re.compile(
    r"""union|sleep|benchmark|waitfor|extractvalue|updatexml|schema|sqlite_master|dbms_"""
    r"""|['"\d][\s)]*+(?:or|and|xor|order|\|\||&&|;|--|/\*)""",
    re.IGNORECASE,
)
# `UN/**/ION` ve `/*!50000SELECT*/` boşluk yerine yorum koyar. Sürümlü yorumun
# içi çalışan koddur; yalnız işaretleri silinir.
_COMMENT: Final = re.compile(r"/\*!\d{0,6}|/\*[^*]{0,64}\*/|\*/")
# Değerin tamamı bir sorguysa bu enjeksiyon değil, veritabanı yönetim arayüzüdür.
_WHOLE_QUERY: Final = re.compile(
    r"\s*+(?:select\s.{1,500}?\sfrom\s|insert\s+into\s|update\s+\S{1,64}\s+set\s|delete\s+from\s"
    r"|explain\s|create\s+table\s|alter\s+table\s)",
    re.IGNORECASE | re.DOTALL,
)
# Uygulamanın kendi sorgusundan çıkmak için bir tırnak, parantez ya da sayı gerekir.
# "union select nedir" araması bu koşulu sağlamaz.
_BREAKOUT: Final = re.compile(r"""\s*+[-(]?\d|[^'")]*+['")]""")
_FLAGS: Final = re.IGNORECASE
#: (teknik, desen, kaçış karakteri de aransın mı)
_PATTERNS: Final = (
    ("UNION SELECT", re.compile(
        r"""\bunion\s++(?:(?:all|distinct)\s++)?+\(?+\s*+select\b\s*+"""
        r"""(?:null\b|0x|[-@('"]|\d|[\w.]{1,64}\s*+[,(]|\*|[\w.]{1,64}\s+from\b)""", _FLAGS), True),
    ("Zaman gecikmesi", re.compile(
        r"""(?:\b(?:and|or|xor|select|if|case|then|else)\b|[;,|+*'(-])[\s(]{0,16}+(?:(?:pg_)?sleep|benchmark)"""
        r"""\s*+\(\s*+\d|\bwaitfor\s+delay\s*+['"]|\bdbms_(?:pipe\.receive_message|lock\.sleep)\s*+\(""",
        _FLAGS), True),
    ("Hata tabanlı", re.compile(r"\b(?:extractvalue|updatexml)\s*+\(", _FLAGS), True),
    ("Şema okuma", re.compile(r"\b(?:from|join)\s+[(`\"\[]?(?:information_schema\b|sqlite_master\b)", _FLAGS), True),
    # İki yan ya sayıdır ya AYNI metindir. `project = 'X' and status = 'Open'` gibi
    # meşru süzgeçlerde iki yan farklıdır.
    ("Mantıksal koşul", re.compile(
        r"""['"\d][\s)]*+(?:or|and|xor|\|\||&&)(?=[\s('"\d])[\s(]*+"""
        r"""(?:\d{1,10}\s*+[=<>]\s*+\d{1,10}\b|(['"])([^'"]{0,32})\1\s*+(?:=|like\b)\s*+\1\2(?:['"]|\Z|\s*+--))""",
        _FLAGS), False),
    ("Sorguyu yorumla kesme", re.compile(r"['\"][\s);]*+--[\s+-]*+\Z"), False),
    ("Sütun sayma", re.compile(r"['\"][\s)]*+order\s+by\s+\d{1,3}\b", _FLAGS), False),
    ("Ardışık sorgu", re.compile(
        r"""['")\d]\s*+;\s*+(?:drop\s+(?:table|database)\b|insert\s+into\b|delete\s+from\b"""
        r"""|update\s+\w{1,64}\s+set\b|declare\s+@|exec(?:ute)?\s+(?:master|xp_|sp_))""", _FLAGS), False),
)


def _inspect(request: WebRequest) -> WebHit | None:
    """İstekteki en güçlü SQL enjeksiyonu izi; yalnız düz yazı içinde geçiyorsa zayıf iz."""
    weak = None
    for value in request.values:
        text = value.text
        if value.location == USER_AGENT and text.lower().startswith("sqlmap/"):
            return make_hit(request, value, 0, "sqlmap aracı")
        if _HINT.search(text) is None:
            continue
        # Örnek ham değerden kesilir; konum yorum silinince birkaç karakter kayabilir.
        plain = _COMMENT.sub(" ", text)
        if _WHOLE_QUERY.match(plain):
            continue
        for technique, pattern, needs_breakout in _PATTERNS:
            match = pattern.search(plain)
            if match is None or (needs_breakout and _BREAKOUT.match(plain) is None):
                continue
            if not is_prose(plain, match.start()):
                return make_hit(request, value, match.start(), technique)
            weak = weak or make_hit(request, value, match.start(), technique, weak=True)
    return make_masked_hit(request, SQL_ATTACK) or weak


def _severity(strong: list[WebHit]) -> ThreatSeverity:
    if not strong:
        return ThreatSeverity.LOW
    # Tek istek, birinin örnek bir enjeksiyonu arama kutusuna yazması olabilir.
    accepted = {hit.sample for hit in strong if hit.request.accepted}
    return ThreatSeverity.HIGH if len(accepted) >= config.SQLI_ACCEPTED_THRESHOLD else ThreatSeverity.MEDIUM


def detect_sql_injection(ctx: DetectionContext) -> list[ThreatFinding]:
    """Şifresiz HTTP isteklerinde uygulamanın SQL sorgusunu değiştirmeye çalışan değerleri bulur.

    Tek anahtar kelime yetmez: sorgudan ÇIKIŞ (tırnak, parantez, sayı) ile SQL yapısı
    birlikte aranır. Yanıt gövdesi saklanmadığından denemenin işe yarayıp yaramadığı
    bilinemez; 2xx kodu yalnız isteğin reddedilmediğini gösterir ve metin bunu söyler.
    """
    logger.info("SQL enjeksiyonu kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    groups = group_hits(ctx.web_requests, _inspect)
    # Parola alanındaki değer maskelidir; iz taşıdığı bilinir, ne olduğu bilinmez.
    masked = Counter(
        (request.src_ip, request.dst_ip) for request in ctx.web_requests
        if request.message.masked_value_suspicious
    ) if groups else Counter()

    for (src_ip, dst_ip), hits in groups.items():
        strong = [hit for hit in hits if not hit.weak]
        shown = strong or hits
        evidence = hit_evidence(shown)
        if strong:
            note = (
                f"Bunların {evidence['success_status_count']} tanesine 2xx yanıtı döndü; bu, isteğin "
                "reddedilmediğini gösterir, saldırının başarılı olduğunu kanıtlamaz. Yetkili bir zafiyet "
                "taraması da aynı izi bırakır."
            )
        else:
            note = "İz uzun bir metnin içinde geçiyor; SQL anlatan bir yazı ya da yorum olabilir."
        findings.append(
            ThreatFinding(
                rule_id="SEC-SQLI-001",
                title="SQL Enjeksiyonu Denemesi",
                severity=_severity(strong),
                description=(
                    f"{src_ip} adresi {dst_ip} adresindeki web sunucusuna SQL enjeksiyonu yapısı taşıyan "
                    f"{len(shown)} istek gönderdi. {note}"
                ),
                evidence=evidence | {"masked_suspicious_count": masked[(src_ip, dst_ip)]},
                source=src_ip,
                destination=dst_ip,
                timestamp=shown[0].request.epoch_time,
            )
        )

    logger.info("SQL enjeksiyonu kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
