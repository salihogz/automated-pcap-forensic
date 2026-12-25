# modules/app_layer/evidence_masking.py
"""
Automated PCAP Forensic Analysis Tool - Rapora yazılacak örnekteki gizli değerleri silme.

`secret_masking` paketi okurken çalışır ve sildiğini kurallar da göremez; bu yüzden yalnız kesin
biçimleri tanır. Buradaki desenler tespitten SONRA, yalnız rapora giden metne uygulanır: geniş
tutulabilirler, çünkü fazladan silinen bir sözcük hiçbir saldırıyı kurallardan saklayamaz.
"""
import re
from urllib.parse import unquote

from modules.app_layer.secret_masking import MASK, mask_secrets, shell_pattern

_NAME = (
    r"(?:pass|pwd|psw|parola|[iıİ]fre|token|secret|credential|cred(?=s?\b)|auth(?!or)|key|session|sess(?=_|-|id)"
    r"|sid\b)"
)
# `select user_password from users` örneğinde silinmesi gereken bir değer yoktur.
_NOT_VALUE = (
    r"(?!(?:from|where|and|or|as|like|in|is|not|null|between|limit|order|group|union|into|values|select|set)\b"
    r"|\*\*\*)"
)
_OPTION_NAME = r"[\w.-]{0,40}?" + _NAME + r"[\w.-]{0,40}"

_SECRETS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    # `--password DEĞER`, `--api-key=DEĞER`, `-pass DEĞER`
    r"(?<![\w-])--?" + _OPTION_NAME + shell_pattern(r"(?: |=)+" + _NOT_VALUE + "VALUE", anchored=False),
    # Bölünmüş ad: `aws configure set aws_secret_access_key DEĞER`, `CONFIG SET requirepass DEĞER`
    r"(?<![\w-])(?=[a-z\d.]{1,40}[_-]|requirepass|masterauth)" + _OPTION_NAME
    + shell_pattern(r" +" + _NOT_VALUE + "VALUE", anchored=False),
    # Tek sözcüklü ad düz yazıda da geçer; değer ancak içinde rakam varsa silinir.
    r"(?<![\w-])" + _OPTION_NAME + shell_pattern(
        r" +(?:(?:is|to|=>) +)?((?=[^\s'\"|;&]{0,40}\d)[^\s'\"|;&(),<>${}]{6,})", anchored=False),
    # Komuttaki HTTP başlığı: adı ne olursa olsun değeri silinir, zararsızlığı bilinenler dışında.
    shell_pattern(
        r"(?:-H|--header|--add-header)(?: |=)*QUOTE1(?!content-|accept|host|user-agent|referer|origin)[\w-]{1,64}"
        r"(?::|%3A) *((?:(?!QUOTE1)[^\r\n])+)", anchored=False),
    shell_pattern(
        r"(?:-H|--header|--add-header)(?: |=)*QUOTE2(?!content-|accept|host|user-agent|referer|origin)[\w-]{1,64}"
        r"(?::|%3A) *((?:(?!QUOTE2)[^\r\n])+)", anchored=False),
    shell_pattern(
        r"(?:-H|--header|--add-header)(?: |=)*(?!content-|accept|host|user-agent|referer|origin)[\w-]{1,64}"
        r"(?::|%3A)([^\s'\"|;&]+)", anchored=False),
    shell_pattern(r"(?:curl|wget)\b[^|;&]{0,200}? (?:-b|--cookie)(?: |=)*VALUE"),
    # Parolayı kısa seçenekle alan araçlar. `mysql -p ad` burada yoktur: orada `ad` veritabanıdır.
    shell_pattern(
        r"(?:docker|podman|helm|az|ldap\w+|mongo\w*|psexec\w*|plink|pscp|crackmapexec|cme|nxc|netexec|evil-winrm|sqlcmd"
        r"|bcp|7z\w?|zip|unzip|rar|unrar|xfreerdp|rdesktop|hydra|medusa|wmic|winrs)(?:\.exe)?\b[^|;&]{0,120}?"
        r" [-/](?:pw|p|w)(?::| )*VALUE"),
    shell_pattern(r"net1? +use\b[^|;&]{0,120}?(?:/|%2F)user(?::|%(?:25)*3A)[^\s%+|;&]{1,64} +(?!/)VALUE"),
    # Ad ile değer: `X-Auth-Key: DEĞER`, `sid=DEĞER`. Saldırı ifadesiyle başlayan değer kanıttır, kalır.
    r"(?<![\w-])" + _OPTION_NAME + r"[\"']?\s{0,4}(?:=|:(?!//)|%3[AD])\s{0,4}[\"']?(?![./])([\w.~+/=%!@#^*-]{4,})",
    # Biçimiyle tanınan anahtarlar; adları ne olursa olsun.
    r"\b((?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_\w{20,}|github_pat_\w{20,}|glpat-[\w-]{20,}|xox[abeprs]-[\w-]{10,}"
    r"|sk-[\w-]{20,}|AIza[\w-]{35}|eyJ[\w-]{8,}\.[\w.-]{4,})",
    r"PRIVATE KEY-----(.+)",
))
_HINTS = (
    "pass", "pwd", "psw", "parola", "fre", "token", "secret", "cred", "auth", "key", "sess", "sid", "-h", "header",
    "cookie", "net", " -", "+-", "20-", " /", "eyj", "akia", "asia", "gh", "xox", "aiza",
)

# Adresin yolundaki anahtar. Noktalı parça dosya adıdır ve kanıttır (`/yukle/aB3x9.php`).
_SEGMENT = re.compile(r"(?<=/)[^/?#;.\s]{8,}(?=[/?#;\s]|\Z)")
_PIECES = re.compile(r"[^-_~ ]{8,}")
_WORD = re.compile(r"[^\W\d]+\d{0,4}")  # `phpMyAdmin2`, `Rapor2024`
_LONG = 32


def _is_key(segment: str) -> bool:
    """Parça rastgele üretilmiş bir anahtara mı benziyor? (`wp-content`, `rapor-2024` ve kayıt numarası değildir)"""
    text = unquote(segment)
    if len(text) >= _LONG and text.isascii() and text.isalnum() and not text.islower() and not text.isdigit():
        return True
    return any(
        _WORD.fullmatch(piece) is None and any(map(str.isdigit, piece)) and any(map(str.isalpha, piece))
        for piece in _PIECES.findall(text)
    )


def mask_path(path: str) -> str:
    """Yoldaki anahtara benzeyen parçaları siler."""
    return _SEGMENT.sub(lambda match: MASK if _is_key(match.group()) else match.group(), path)


def _hide(match: re.Match[str]) -> str:
    start, end = (position - match.start() for position in match.span(match.lastindex or 1))
    whole = match.group()
    return whole[:start] + MASK + whole[end:]


def mask_evidence(text: str) -> str:
    """Rapora yazılacak metin: `mask_secrets`in sildikleri ve sır olması muhtemel her değer."""
    text = mask_secrets(text)
    lowered = text.lower()
    if any(hint in lowered for hint in _HINTS):
        for pattern in _SECRETS:
            text = pattern.sub(_hide, text)
    return text
