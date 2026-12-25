# modules/rules/webshell.py
"""Web shell kullanımı kuralı: SEC-WEBSHELL-001."""
import logging
import re
from typing import Final

import config
from modules.app_layer.http import escape_text
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.web_requests import (
    BODY,
    HEADER,
    USER_AGENT,
    WebHit,
    WebRequest,
    group_hits,
    hit_evidence,
    make_hit,
)

logger = logging.getLogger(__name__)

_FLAGS: Final = re.IGNORECASE
_SCRIPT: Final = re.compile(r"\.(?:php[3-8]?|phtml|phar|aspx?|ashx|asmx|jspx?|cfm|cgi|pl)(?=/|\Z)", _FLAGS)
_KNOWN_NAME: Final = re.compile(
    r"/(?:c99|r57|b374k|wso\d{0,2}|alfa(?:shell|cgiapi)?|indoxploit|weevely|p0wny(?:-?shell)?|chinachopper"
    r"|cmdasp|aspxspy|jspspy|antsword|behinder|godzilla|(?:web|cmd|php|simple-?)-?(?:shell|backdoor))"
    r"\.(?:php[3-8]?|phtml|aspx?|jspx?)\Z", _FLAGS,
)
# Bu klasörler resim ve belge içindir; oradan betik ÇALIŞMASI başlı başına şüphelidir.
# `files` ve `upload` bilerek yok: Nextcloud `/apps/files/...php`, yükleme sayfaları da
# `/upload/index.php` kullanır.
_UPLOAD_SCRIPT: Final = re.compile(
    r"/(?:uploads|images?|img|tmp|temp|avatars?|attachments?)/(?:[^/]{1,128}/){0,8}[^/]{1,128}"
    r"\.(?:php[3-8]?|phtml|phar|aspx?|ashx|jspx?)\Z", _FLAGS,
)
# Kabuğa kod gönderen istemcilerin (China Chopper, AntSword) istek gövdesi.
_CODE_SENT: Final = re.compile(
    r"\A\s*+@?(?:eval|assert|system|passthru|shell_exec|create_function)\s*+\(.{0,64}?"
    r"(?:base64_decode|\$_(?:post|get|request)|request\.item|gzinflate)"
    r"|\A\s*+@ini_set\s*+\(\s*+['\"]display_errors|\Aresponse\.write\(\s*+['\"]->\|"
    # "@ini_set" ifadesinin base64 yazımı; harf düzeni sabittir.
    r"|\A(?-i:QGluaV9zZXQ)", _FLAGS | re.DOTALL,
)
_COMMAND_NAMES: Final[frozenset[str]] = frozenset({"cmd", "command", "exec", "execute", "komut"})
# Sıradan sitelerde de kullanılan adlar (`list.php?c=id`); burada yalnız belirgin komut sayılır.
_VAGUE_NAMES: Final[frozenset[str]] = frozenset({"c", "x", "0", "1", "run", "shell", "system"})
# Değerin TAMAMI komut olmalı; ayraçla EKLENEN komut SEC-CMDI-001'in konusudur.
_BARE_COMMAND: Final = re.compile(
    r"\A\s*+(?:whoami|id|ls|dir|pwd|uname|hostname|ipconfig|ifconfig|netstat|ps|env|systeminfo|tasklist)"
    r"(?:\s++[-/][\w/-]{1,20}){0,4}\s*+\Z", _FLAGS,
)
_FULL_COMMAND: Final = re.compile(
    r"\A\s*+(?:/(?:usr/)?s?bin/)?+(?:"
    r"(?:cat|ls|dir|type|head|tail|find|cd|rm|cp|mv|mkdir)\s++(?:-[\w-]{1,12}\s++)?(?:/|\.\.?/|~|[a-z]:\\)"
    r"|(?:wget|curl|certutil|bitsadmin)\s.{0,120}?https?://|net\s++(?:user|localgroup|view|group)\b"
    r"|(?:ba|da|z)?sh\s++-[ci]\b|cmd(?:\.exe)?\s++/[ck]\b|powershell(?:\.exe)?\s++-|(?:nc|ncat)\s++-?\w"
    r"|(?:python[23]?|perl|php)\s++-[cer]\b|chmod\s++[0-7+]"
    r"|(?:whoami|ipconfig|ifconfig|systeminfo)\b|uname\s++-a\b)", _FLAGS,
)

_KNOWN: Final[str] = "Bilinen web shell adı"
_UPLOADED: Final[str] = "Yükleme klasöründeki betiğe POST"


def _inspect(request: WebRequest) -> WebHit | None:
    """İstekteki web shell izi. Yalnız adrese dayanan izler zayıftır."""
    path = request.values[0]
    named = _KNOWN_NAME.search(path.text)
    is_script = _SCRIPT.search(path.text) is not None
    for value in request.values[1:]:
        if value.location in (USER_AGENT, HEADER):
            continue
        if value.location == BODY and _CODE_SENT.search(value.text) is not None:
            return make_hit(request, value, 0, "Gövdede çalıştırılacak kod")
        name = value.name.lower()
        if not is_script or not (name in _COMMAND_NAMES or name in _VAGUE_NAMES):
            continue
        if _FULL_COMMAND.match(value.text) or (name in _COMMAND_NAMES and _BARE_COMMAND.match(value.text)):
            return make_hit(request, value, 0, "Betiğe komut gönderme")
    # Reddedilen ad yoklaması, var olmayan bir kabuğu arayan tarama gürültüsüdür.
    if not request.accepted:
        return None
    if named is not None:
        return make_hit(request, path, named.start(), _KNOWN, weak=True)
    if request.message.method == "POST" and (match := _UPLOAD_SCRIPT.search(path.text)) is not None:
        return make_hit(request, path, match.start(), _UPLOADED, weak=True)
    return None


def _select(hits: list[WebHit]) -> list[WebHit]:
    """Yükleme klasörüne az sayıda POST tek başına sayılmaz: bir yükleme işleyicisi olabilir."""
    uploads = sum(hit.technique == _UPLOADED for hit in hits)
    if uploads >= config.WEBSHELL_UPLOAD_POST_THRESHOLD or any(not hit.weak for hit in hits):
        return hits
    return [hit for hit in hits if hit.technique != _UPLOADED]


def _severity(hits: list[WebHit]) -> ThreatSeverity:
    strong = [hit for hit in hits if not hit.weak]
    if any(hit.request.accepted for hit in strong):
        return ThreatSeverity.HIGH
    # Yanıtların HEPSİ red ise kabuk büyük olasılıkla yoktur; kod görülmediyse bilinmiyordur.
    if strong and len(strong) == len(hits) and all(
        hit.request.status is not None and hit.request.status >= 400 for hit in strong
    ):
        return ThreatSeverity.LOW
    return ThreatSeverity.MEDIUM


def detect_webshell(ctx: DetectionContext) -> list[ThreatFinding]:
    """Sunucuya yerleştirilmiş bir web shell'in kullanıldığını gösteren istekleri bulur.

    Komut çalıştırma açığından farkı: burada değerin TAMAMI komuttur ve doğrudan bir
    betiğe gider; yani betik zaten bunun için konmuştur. Komutun çıktısı saklanmadığı
    için çalışıp çalışmadığı kesin söylenmez.
    """
    logger.info("Web shell kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    for (src_ip, dst_ip), hits in group_hits(ctx.web_requests, _inspect).items():
        shown = _select(hits)
        if not shown:
            continue
        evidence = hit_evidence(shown)
        scripts = sorted({hit.request.values[0].text[:120] for hit in shown})
        findings.append(
            ThreatFinding(
                rule_id="SEC-WEBSHELL-001",
                title="Web Shell Kullanımı Şüphesi",
                severity=_severity(shown),
                description=(
                    f"{src_ip} adresi {dst_ip} adresindeki web sunucusunda web shell kullanımına benzeyen "
                    f"{len(shown)} istek yaptı; {evidence['success_status_count']} tanesine 2xx yanıtı döndü. Bu, "
                    "komutun çalıştığını kanıtlamaz: listelenen betikler sunucuda aranmalı, sahibi ve yüklenme "
                    "tarihi incelenmeli. Meşru bir yönetim betiği ya da yetkili bir tarama da aynı izi bırakabilir."
                ),
                evidence=evidence | {"requested_scripts": [escape_text(script) for script in scripts[:10]]},
                source=src_ip,
                destination=dst_ip,
                timestamp=shown[0].request.epoch_time,
            )
        )

    logger.info("Web shell kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
