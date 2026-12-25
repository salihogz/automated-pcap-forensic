# modules/rules/sql_injection.py
"""SQL enjeksiyonu denemesi kuralı: SEC-SQLI-001."""
import logging
import re
from collections import Counter
from typing import Final

import config
from modules.app_layer.secret_masking import SQL_ATTACK, strip_sql_comments
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.web_requests import (
    BODY,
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
    r"""|['"\d][\s)]*+(?:or|and|xor|order|\|\||&&|;|--|/\*|\#)"""
    r"""|\(\s*select\b|\binto\s+(?:out|dump)file\b""",
    re.IGNORECASE,
)
# Değerin tamamı bir sorguysa bu enjeksiyon değil, veritabanı yönetim arayüzüdür.
_WHOLE_QUERY: Final = re.compile(
    r"(?:\s++|--[^\n]*+\n|#[^\n]*+\n)*+(?:select\s.{1,500}?\sfrom\s|(?:insert|replace)\s+into\s|update\s+\S{1,64}\s+set\s"
    r"|delete\s+from\s|explain\s+(?:analyze\s+|extended\s+)?(?:select|insert|update|delete|with)\s"
    r"|create\s+(?:or\s+replace\s+)?(?:table|view)\s|alter\s+table\s)",
    re.IGNORECASE | re.DOTALL,
)
# Sorgu gibi başlayan ama tırnağı fazla olan değer (`select a from b' UNION ...`) enjeksiyondur.
_QUOTE: Final = re.compile(r"""['"`]|--|#""")
_LITERAL: Final = re.compile(
    r"""'(?:[^'\\]|\\.|'')*+'|"(?:[^"\\]|\\.|"")*+"|`[^`]*+`|(?:--|#)[^\n]*+""", re.DOTALL)
# `N'metin'`, `E'metin'` gibi önekler dışında metin bir sözcüğe bitişik başlamaz.
_WORD_BEFORE: Final = re.compile(r"\w[nexb]\Z|[^\Wnexb]\Z", re.IGNORECASE)
_QUERY_INSIDE: Final = re.compile(r"\bunion\b.{0,40}\bselect\b", re.IGNORECASE | re.DOTALL)
# Uygulamanın kendi sorgusundan çıkmak için bir tırnak, parantez ya da sayı gerekir.
# "union select nedir" araması bu koşulu sağlamaz.
_BREAKOUT: Final = re.compile(r"""\s*+[-(]?\d|[^'")]*+['")]""")
_FLAGS: Final = re.IGNORECASE
#: (teknik, desen, kaçış karakteri de aransın mı)
_PATTERNS: Final = (
    ("UNION SELECT", re.compile(
        r"""\bunion(?:\s++(?:all|distinct)\b)?+(?:[\s(]++select\b\s*+"""
        r"""(?:null\b|0x|[-@('"]|\d|[\w.]{1,64}\s*+[,(]|\*|[\w.]{1,64}\s+from\b)"""
        r"""|\s++values\s*+\(|\s++table\s+\w{1,64}\s*+(?:--|\#\s*\Z))""", _FLAGS), True),
    ("Dosyaya yazma", re.compile(r"\binto\s+(?:out|dump)file\s*+['\"]", _FLAGS), True),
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
        r"""(?:not\s++)?+"""
        r"""(?:\d{1,10}\s*+[=<>]\s*+\d{1,10}\b"""
        # Sayılar aynı olmalı: `40 or 43 in (109 cm)` televizyon aramasıdır.
        r"""|(?P<n>\d{1,10})\s*+(?:like\s*+(?P=n)\b|in\s*+\(\s*+(?P=n)\s*+\))"""
        r"""|(?P<q>['"])(?P<t>[^'"]{0,32})(?P=q)\s*+(?:=|like\b)\s*+(?P=q)(?P=t)(?:['"]|\Z|\s*+--)"""
        # Son tırnak uygulamanınkidir: sıradan süzgeç (`'Epic Link' != ''`) tırnağını kendi kapatır.
        r"""|(?P<e>['"])[^'"]{0,32}(?P=e)\s*+(?:<>|!=)\s*+(?P=e)[^'"]{0,32}\Z)"""
        r"""|['"][\s)]*+(?:or|\|\|)[\s(]*+(?:not\s++)?+"""
        r"""(?:true|\d{1,10})[\s)]*+(?:--[\s+-]*+|\#)\Z""",
        _FLAGS), False),
    ("Sorguyu yorumla kesme", re.compile(
        r"['\"][\s);]*+--[\s+-]*+\Z|\A[\w.@-]{3,32}'[\s);]*+\#\Z"), False),
    ("Sütun sayma", re.compile(r"['\"][\s)]*+order\s+by\s+\d{1,3}\b", _FLAGS), False),
    ("Ardışık sorgu", re.compile(
        r"""['")\d]\s*+;\s*+(?:drop\s+(?:table|database)\b|insert\s+into\b|delete\s+from\b"""
        r"""|update\s+\w{1,64}\s+set\b|declare\s+@|exec(?:ute)?\s+(?:master|xp_|sp_))""", _FLAGS), False),
    ("Alt sorgu", re.compile(
        r"""['"\d][\s)]*+(?:or|and|xor|\|\||&&)\s*+(?:not\s++)?+(?:exists\s*+)?+\(\s*+select\s+"""
        r"""(?:\d|@@|[\w.*]{1,64}\s+from\b)"""
        r"""|\b(?:(?:ascii|ord|substr|substring|mid|length|char_length)\s*+\((?:[\w\s]{1,32},)?|convert\s*+\([\w\s]{1,32},)\s*+"""
        r"""\(\s*+select\b""", _FLAGS), True),
)


def _is_whole_query(text: str, is_cut: bool) -> bool:
    """Değerin tamamı düzgün bir sorgu mu? Kesik metinde kapanmamış son tırnak olağandır."""
    if _WHOLE_QUERY.match(text) is None:
        return False
    position = 0
    while (quote := _QUOTE.search(text, position)) is not None:
        literal = _LITERAL.match(text, quote.start())
        if literal is None:
            return is_cut
        # `b' UNION ... WHERE 'a` da bir çift tırnaktır; sözcüğe bitişik oluşu onu ele verir.
        before = text[max(0, quote.start() - 2):quote.start()]
        after = text[literal.end():literal.end() + 1]
        # Bitişiklik tek başına olağandır (`LIKE'%a%'`, `_utf8mb4'ad'`); içinde sorgu varsa değildir.
        if (_WORD_BEFORE.search(before) or after.isalnum()) and _QUERY_INSIDE.search(literal.group()) is not None:
            return False
        position = literal.end()
    return True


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
        plain = strip_sql_comments(text)
        if _is_whole_query(plain, value.location == BODY and request.message.body_cut):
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
