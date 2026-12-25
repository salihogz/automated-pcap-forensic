# modules/rules/command_injection.py
"""Web üzerinden komut çalıştırma denemesi kuralı: SEC-CMDI-001."""
import logging
import re
from typing import Final

from modules.app_layer.secret_masking import COMMAND_ATTACK
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.web_requests import (
    BODY,
    SEARCH_NAMES,
    RequestValue,
    WebHit,
    WebRequest,
    group_hits,
    hit_evidence,
    is_prose,
    make_hit,
    make_masked_hit,
)

logger = logging.getLogger(__name__)

# Boşluk süzgecini aşmak için `${IFS}` ya da `<` kullanılır.
_GAP: Final[str] = r"(?:\s|\$\{?IFS\}?(?:\$\d)?|<)++"
_BIN: Final[str] = r"\s*+(?:/(?:usr/)?(?:local/)?s?bin/)?+"
_IP: Final[str] = r"\d{1,3}(?:\.\d{1,3}){3}"
# Komut adı tek başına yetmez ("elma; cat food"), komuta ÖZGÜ bir argüman istenir.
_COMMANDS: Final[str] = "|".join((
    r"(?:whoami|ifconfig|ipconfig|systeminfo|busybox)\b",
    rf"(?:cat|head|tail|tac|nl|ls|dir|type){_GAP}(?:-\w{{1,10}}{_GAP})?(?:/|\.\.|~|[a-z]:\\)",
    rf"(?:wget|curl|fetch|tftp|ftpget|certutil|bitsadmin){_GAP}.{{0,120}}?(?:https?://|ftp://|{_IP})",
    rf"(?:ba|da|a|z|k|c)?sh{_GAP}(?:-[ci]\b|/|[^\s;|&]{{1,64}}\.sh\b)",
    rf"(?:nc|ncat|netcat){_GAP}(?:-[a-z]|[\w.]{{1,64}}{_GAP}\d{{1,5}}\b)",
    rf"(?:python[23]?|perl|ruby|php|node){_GAP}-[cer]\b",
    rf"(?:powershell|pwsh)(?:\.exe)?{_GAP}-",
    rf"cmd(?:\.exe)?{_GAP}/[ck]\b",
    rf"ping{_GAP}-[cnwi]{_GAP}\d",
    rf"sleep{_GAP}\d",
    rf"chmod{_GAP}(?:[0-7]{{3,4}}\b|\+x)",
    rf"rm{_GAP}-[rf]",
    rf"cd{_GAP}/(?:tmp|var|dev|mnt|root)\b",
    rf"uname{_GAP}-a",
    rf"net{_GAP}user\b",
    rf"nslookup{_GAP}(?:[\w-]{{1,63}}\.){{1,8}}[a-z]{{2,}}\b",
    # `{cat,/etc/passwd}` kabukta boşluksuz komuttur.
    r"\{(?:cat|ls|head|tail|wget|curl|nc|bash|sh|ping|chmod),[^{}\s,]{0,64}[/.][^{}\s]{0,64}\}",
))
_FLAGS: Final = re.IGNORECASE
_HINT: Final = re.compile(
    r"[;|&`\n]|\$\(|\(\)|java|allow_url|auto_prepend|call_user_func|_memberaccess|[{%$#*]\{|<%=|__|@org|@ognl|freemarker",
    _FLAGS,
)
_PATTERNS: Final = (
    ("Shellshock", re.compile(r"\A\s*+\(\)\s*+\{")),
    ("Ayraçla eklenmiş komut", re.compile(rf"(?:[;|&`\n]|\$\(){_BIN}(?:{_COMMANDS})", _FLAGS)),
    # `/???/c?t /etc/passwd`: kabuk joker karakterli yolu komutun kendisine açar.
    ("Joker karakterle gizlenmiş komut", re.compile(
        rf"(?:[;|&`\n]|\$\()\s*+(?=/[^\s?*]{{0,40}}[?*])(?:/[\w?*\[\].-]{{1,20}}){{2,4}}{_GAP}(?:-\w|/|\.\.|~)",
        _FLAGS,
    )),
    # `id`, `ls` sıradan sözcük ve alan adıdır (`fields=name;id`). Yalnız sayı/IP
    # alanına eklendiyse ya da komut yerleştirme içindeyse sayılır.
    ("Ayraçla eklenmiş kısa komut", re.compile(
        rf"(?:\A[\d.: \t]*+(?:\r\n|[;|&`\n]{{1,2}})|\$\(|`|&&|\|\|){_BIN}"
        rf"(?:id|ls|dir|pwd|uname|hostname|netstat|env|ps)(?:{_GAP}-\w{{1,10}})?\s*+(?:\Z|[;|&`)#>\n])", _FLAGS)),
    ("PHP ayarı ekleme", re.compile(r"\b(?:allow_url_include|auto_prepend_file)\s*+=", _FLAGS)),
    ("Çatı açığıyla kod çalıştırma", re.compile(
        r"\bjava\.lang\.(?:runtime|processbuilder)\b|#_memberaccess\b|\bcall_user_func_array\b", _FLAGS)),
    # Değişkene ATAMA aranır: `${#liste}` şablon dillerinde sıradan bir uzunluk ifadesidir.
    ("Struts ifadesi (OGNL)", re.compile(
        r"[%$]\{\s*+\(?\s*+#[a-z_]\w{0,40}\s*+=|%\{\s*+\(?\s*+#context\b"
        r"|@(?:java\.lang|ognl|org\.apache\.struts2?)\.[\w.$]{1,80}@", _FLAGS)),
    # `{{7*7}}` yalnız iki sayının çarpımıdır; hiçbir sayfa bunu göndermez, sonucu 49 mu diye bakılır.
    ("Şablon enjeksiyonu (SSTI)", re.compile(
        r"(?:\{\{|[$#*]\{|<%=)\s*+\d{1,10}\s*+\*\s*+'?\d{1,10}'?\s*+(?:\*\s*+\d{1,10}\s*+){0,4}(?:\}|%>)"
        r"|\{\{\s*+config(?:\.items\(|\[|\s*+\}\})|\|\s*+attr\(\s*+['\"]__"
        r"|__(?:subclasses__\s*+\(|(?:mro|globals|builtins)__\s*+[.\[])"
        r"|\bfreemarker\.template\.utility\.execute\b", _FLAGS)),
)
# Kurulum ve derleme sistemleri komutun kendisini gövdede taşır; orada ayraç sıradandır.
_WHOLE_SCRIPT: Final = re.compile(
    r"\s*+(?:#!|(?:cd|sudo|apt|apt-get|yum|dnf|curl|wget|docker|npm|pip|git|echo|mkdir|export|set|make)\s)", _FLAGS
)


# Saldırı değerde değil alanın ADINDADIR: Spring, `class.module.classLoader...` adını nesne yolu sanıp yazar.
_CLASS_LOADER: Final = re.compile(
    r"\bclass(?:\.|\[['\"]?)(?:module['\"]?(?:\.|\]\.?\[?)['\"]?)?classloader\b", _FLAGS
)


_TEMPLATE_OPEN: Final = re.compile(r"\{[{%]|[$#*]\{|<%")


# Kabuğun sildiği yazımlar: `c\\at`, `c$@at`, `c$*at`, `c${bos}at`, c``at. `${IFS}` boşluktur, silinmez.
_SHELL_NOISE: Final = re.compile(r"\\(?=[\w/.-])|\$[@*]|\$\{(?!IFS)[a-z_]\w{0,30}\}|``|\$\(\)", _FLAGS)
# Kabuk `c''at` ve `w'h'oami` yazımlarını düz komut olarak okur.
_SPLIT_WORD: Final = re.compile(r"(?<=[a-z])(?:\'\'|\"\"|'([a-z]{1,8})'|\"([a-z]{1,8})\")(?=[a-z])", _FLAGS)


def _is_weak(value: RequestValue, match: re.Match[str]) -> bool:
    # Uzun düz yazı gövdede ve arama kutusunda olağandır. `ip=` gibi bir sorgu alanında değildir:
    # yükün önüne 12 sözcük yazmak bulguyu LOW'a indiriyordu.
    if is_prose(value.text, match.start()) and (value.location == BODY or value.name.lower() in SEARCH_NAMES):
        return True
    # Python kaynak kodu bu adları içerir; saldırıda ise bir şablon ayracının içindedirler.
    if value.location == BODY and match.group().startswith("__") and (
        _TEMPLATE_OPEN.search(value.text, 0, match.start()) is None
    ):
        return True
    # Gövdede ters tırnak Markdown'dur, satır başı da çok satırlı metindir.
    return value.location == BODY and (match.group()[0] in "`\n" or _WHOLE_SCRIPT.match(value.text) is not None)


def _inspect(request: WebRequest) -> WebHit | None:
    """İstekteki en güçlü komut izi; yalnız meşru da olabilecek iz varsa zayıf iz."""
    weak = None
    for value in request.values:
        if value.name and (match := _CLASS_LOADER.search(value.name)) is not None:
            field = RequestValue(value.location, "", value.name)
            return make_hit(request, field, match.start(), "Sınıf yükleyicisine erişim (Spring4Shell)")
        if _HINT.search(value.text) is None:
            continue
        if "'" in value.text or '"' in value.text:
            joined = _SPLIT_WORD.sub(lambda match: match.group(1) or match.group(2) or "", value.text)
            value = RequestValue(value.location, value.name, joined)
        texts = [value]
        if (cleaned := _SHELL_NOISE.sub("", value.text)) != value.text:
            texts.append(RequestValue(value.location, value.name, cleaned))
        for text in texts:
            for technique, pattern in _PATTERNS:
                if (match := pattern.search(text.text)) is None:
                    continue
                if not _is_weak(text, match):
                    return make_hit(request, text, match.start(), technique)
                weak = weak or make_hit(request, text, match.start(), technique, weak=True)
    return make_masked_hit(request, COMMAND_ATTACK) or weak


def _severity(strong: list[WebHit]) -> ThreatSeverity:
    if not strong:
        return ThreatSeverity.LOW
    if any(hit.request.accepted for hit in strong):
        return ThreatSeverity.HIGH
    # İnternete açık her adrese gelen, çoğu 404 alan kör tarama da böyledir.
    return ThreatSeverity.MEDIUM


def detect_command_injection(ctx: DetectionContext) -> list[ThreatFinding]:
    """Şifresiz HTTP isteğinde sunucuda komut çalıştırmaya çalışan değerleri bulur.

    Ayraç (`;`, `|`, `$(`) ile argümanlı bir komut BİRLİKTE aranır. Komutun çıktısı
    yanıt gövdesindedir ve saklanmaz; 2xx kodu komutun çalıştığını kanıtlamaz.
    """
    logger.info("Komut çalıştırma denemesi kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    for (src_ip, dst_ip), hits in group_hits(ctx.web_requests, _inspect).items():
        strong = [hit for hit in hits if not hit.weak]
        shown = strong or hits
        evidence = hit_evidence(shown)
        if strong:
            note = (
                f"Bunların {evidence['success_status_count']} tanesine 2xx yanıtı döndü; bu, komutun çalıştığını "
                "kanıtlamaz. Hedefin sonraki bağlantıları (dosya indirme, dışarıya kabuk) ayrıca incelenmeli. "
                "Yetkili bir zafiyet taraması da aynı izi bırakır."
            )
        else:
            note = "İz bir yazının ya da komut taşıyan bir yönetim aracının parçası olabilir."
        findings.append(
            ThreatFinding(
                rule_id="SEC-CMDI-001",
                title="Web Üzerinden Komut Çalıştırma Denemesi",
                severity=_severity(strong),
                description=(
                    f"{src_ip} adresi {dst_ip} adresindeki web sunucusuna işletim sistemi komutu ya da kod "
                    f"çalıştırma yapısı taşıyan {len(shown)} istek gönderdi. {note}"
                ),
                evidence=evidence,
                source=src_ip,
                destination=dst_ip,
                timestamp=shown[0].request.epoch_time,
            )
        )

    logger.info("Komut çalıştırma denemesi kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
