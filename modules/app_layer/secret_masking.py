# modules/app_layer/secret_masking.py
"""
Automated PCAP Forensic Analysis Tool - HTTP metnindeki parola ve anahtarları gizleme.

Gizlenen değer hiçbir yerde saklanmaz; geriye yalnız saldırı izi taşıyıp taşımadığı kalır.
Girdi saldırganın denetimindedir: desenler geri dönüşe (backtracking) kapalı ya da sınırlıdır.
"""
import re
from urllib.parse import unquote

# "ifre", hem "sifre" hem "şifre"nin bütün kodlamalarını (UTF-8, Latin-5, %C5%9F) yakalar.
_KEY = (
    r"(?:pass|pwd|psw|parola|[iıİ]fre|%C4%B[01]fre|token|secret|api_?key"
    r"|(?<![a-z0-9])pw(?![a-z0-9]))"
)
# Düzenli ifadeyi her istekte çalıştırmamak için ucuz ön eleme.
_KEY_HINTS = ("pass", "pw", "psw", "parola", "fre", "token", "secret", "key")
# Ayraç düz (`=`, `:`) ya da başka bir adresin içine gömülü, kodlanmış olabilir.
_PAIR = re.compile(
    _KEY + r"""[^&=?/\s#;,:"'<>{}\\]{0,64}?["'\]\\]{0,4}+[ \t]{0,8}+(=|:|%(?:25)*3[DA])[ \t]{0,8}+""",
    re.IGNORECASE,
)
_XML = re.compile(
    r"<(?![/!?])[^<>]{0,64}?" + _KEY + r"[^<>]{0,256}+(?<!/)>(?:<!\[CDATA\[)?+([^<]+)", re.IGNORECASE
)
_MULTIPART = re.compile(
    r"""(?<![a-z*])name="?[^"\r\n]{0,64}?""" + _KEY
    + r"""[^"\r\n]*+"?+[^\r\n]*+(?:\r?\n[^\r\n]++){0,8}+\r?\n\r?\n(.*?)(?=\r?\n--|\Z)""",
    re.IGNORECASE | re.DOTALL,
)
# Metin sınırında kesilen adreste `@` görünmez; sondaki sayı ise port numarasıdır.
_AUTHORITY = re.compile(r"://(?!\[)([^/?#\s&]*+)")
_PORT = re.compile(r"\d{0,5}")

# Değerin nerede bittiği biçime bağlı. Erken bitirmek parolanın kuyruğunu sızdırır.
_FORM_VALUE = re.compile(r"[^&\r\n]*")
_NESTED_VALUE = re.compile(r"(?:(?!%(?:25)*26)[^&\r\n])*", re.IGNORECASE)
_ATTRIBUTE_VALUE = re.compile(r"""(["'])([^"'<>&\r\n]*)\1(?=[\s/>?])""")
_QUOTED_VALUES = (
    re.compile(r'\\"((?:(?!\\")[^\r\n])*)'),
    re.compile(r'"((?:[^"\\]|\\.)*+)', re.DOTALL),
    re.compile(r"'((?:[^'\\]|\\.)*+)", re.DOTALL),
    re.compile(r"%(?:25)*22((?:%(?:25)*5C%(?:25)*22|(?!%(?:25)*22)[^&\r\n])*+)", re.IGNORECASE),
)
_BARE_JSON_VALUE = re.compile(r"[\w.+-]*(?=\s*[,}\]])")
_CONTAINER_VALUE = re.compile(r"[\[{][^\]}]*")
# Maskeleme SQL injection izini de siler; iz varsa kuralın bundan haberi olmalı.
_SUSPICIOUS = re.compile(
    r"""['"`;<$|]|--|/\*|%(?:25)*(?:2[247]|3[BC]|60|7C|2D%(?:25)*2D)|\\u00(?:2[247]|3[bc])|&(?:\#|apos|quot|lt)""",
    re.IGNORECASE,
)
MASK = "***"

# Adı parola alanına benzemeyen gizli değerler: adres içindeki oturum anahtarı, tek kullanımlık
# bağlantı, komut satırındaki parola ve ad/değer nitelikleri ayrı yazılmış XML.
_SPACE = r"(?:\s|\+|%(?:25)*20)"
# Tırnaklı değer kapanışa, tırnaksız değer boşluk ya da kabuk ayracına kadar sürer; adresin içinde
# bunların hepsi kodlanmış olabilir. Değerin KENDİ kodlanmış karakteri (`%21`) bitiş sayılmaz.
_QUOTE_1, _QUOTE_2 = r"(?:'|%(?:25)*27)", r"(?:\"|%(?:25)*22)"
_QUOTE, _COLON = rf"(?:{_QUOTE_1}|{_QUOTE_2})", r"(?::|%(?:25)*3A)"
_PIPE = rf"{_QUOTE}?{_SPACE}*(?:\||%(?:25)*7C)(?:[^;&|]{{0,32}}[^\w;&|]|%(?:25)*20)?"
# Sözcük başı; kodlanmış boşluğun (`%20net`) son rakamı da sözcük karakteridir.
_START = r"(?:\b|(?<=%[0-9a-fA-F]{2}))"
_VALUE = (
    rf"(?:{_QUOTE_1}((?:(?!{_QUOTE_1})[^\r\n&])+)|{_QUOTE_2}((?:(?!{_QUOTE_2})[^\r\n&])+)"
    r"|((?:(?!%(?:25)*(?:2[0267]|3B|7C|0[AD]))[^\s'\"|;&+])+))"
)


def shell_pattern(pattern: str, *, anchored: bool = True) -> str:
    """Komut deseni: boşluk her kodlamasıyla, `VALUE` gizlenecek değerle, `QUOTE1/2` tırnakla eşleşir."""
    pattern = pattern.replace(" ", _SPACE).replace("VALUE", _VALUE)
    return (_START if anchored else "") + pattern.replace("QUOTE1", _QUOTE_1).replace("QUOTE2", _QUOTE_2)


_SECRETS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    r"[;?&]\w{0,16}sess(?:ion)?_?id=([^&?\#;/\s]+)",
    r"/(?:[\w-]{0,24}(?:reset|recover|verify|activat|confirm|invit|magic|unsubscribe)[\w-]{0,24})"
    r"/((?=[A-Za-z_-]*\d)[\w.~-]{8,})",
    # `mysql -p ad` parola SORAR, `ad` veritabanıdır; ötekilerde boşluktan sonrası paroladır.
    shell_pattern(r"(?:mysql\w*|mariadb)\b[^|;&]{0,120}? -pVALUE"),
    shell_pattern(r"(?:sshpass|useradd|usermod)\b[^|;&]{0,120}? -p *VALUE"),
    shell_pattern(r"redis-cli\b[^|;&]{0,120}? -a *VALUE"),
    shell_pattern(r"openssl\b[^|;&]{0,120}? -(?:k|pass(?:in|out)? +pass:) *VALUE"),
    shell_pattern(r"(?:smbclient|rpcclient|smbmap)\b[^|;&]{0,120}? -U *[^\s%|;&+]{1,64}(?:%25|%)VALUE"),
    shell_pattern(
        r"(?:curl|wget)\b[^|;&]{0,200}? (?:-u|--user)(?: |=)*" + _QUOTE + r"?[^\s:|;&%+]{1,64}" + _COLON + "VALUE"
    ),
    shell_pattern(r"net1? +user +[^\s%|;&+/]{1,64} +(?!/)VALUE"),
    shell_pattern(r"echo +" + _QUOTE + r"?[^\s:%|;&+]{1,64}" + _COLON + "VALUE" + _PIPE + r"chpasswd\b"),
    shell_pattern(r"echo +VALUE" + _PIPE + r"passwd\b"),
    shell_pattern(r"identified +(?:with +\S{1,64}? +)?by +VALUE"),
    # `Bearer` düz yazıda da geçen bir sözcüktür; anahtar ise en az bu kadar uzundur.
    shell_pattern(r"bearer +([\w.~/%=+-]{8,})"),
    shell_pattern(r"authorization['\"]?(?: |:|%(?:25)*3A)+(?:basic|token|digest) +([\w.~/%=+-]{4,})"),
    r"""name=["'][^"'<>]{0,64}?""" + _KEY + r"""[^"'<>]{0,64}["'][^<>]{0,64}?value=["']([^"'<>]+)""",
))
_SECRET_HINTS = ("sess", "reset", "recover", "verify", "activat", "confirm", "invit", "magic", "unsubscribe",
                 " -", "+-", "20-", "value=", "bearer", "authorization", "identified", "echo", "net")
# Adı oturum anahtarı söyleyen başlık ya da çerez: baştaki anahtar silinir, ardındaki saldırı izi kalır.
_SECRET_HEADER = re.compile(r"key|token|auth|secret|sess|sid", re.IGNORECASE)
_MIN_SECRET = 6
# Express çerezi `s%3A<anahtar>.<imza>` yazar: ayraç ve base64 karakterleri kodlanmış olabilir.
_LEADING_SECRET = re.compile(r"\s*(?:[\w.~+/=:|-]|%(?:25)*(?:3[ADF]|2[BCF]|7C)){6,}", re.IGNORECASE)
_RANDOM_VALUE = re.compile(r"\s*(?=[a-z\d_~+/=-]{0,64}\d)(?=[a-z\d_~+/=-]{0,64}[a-z])[a-z\d_~+/=-]{12,}", re.IGNORECASE)
_BREAKOUT_BEFORE = re.compile(r"\w?[^\w]*\Z")
# Adres, sürüm ya da dil taşıyan başlıklar; baştaki değer analistin baktığı kanıttır.
_PLAIN_HEADERS = frozenset({
    "referer", "origin", "host", "user-agent", "accept", "accept-language", "accept-encoding", "content-type",
    "content-disposition", "content-encoding", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip",
    "client-ip", "x-client-ip", "true-client-ip", "via", "from",
})

SQL_ATTACK, JNDI_ATTACK, COMMAND_ATTACK = "SQL", "JNDI", "CMD"
# Yalnız gizlenecek değerde aranır. Parolada tırnak, `$` ve `;` olağandır; bunlar tek başına iz
# sayılmaz, insanın parola seçmeyeceği bir sorgu ya da ifade yapısı aranır.
_MASKED_ATTACKS = (
    (SQL_ATTACK, re.compile(
        r"""['"][\s)]*+(?:or|and|xor|\|\||&&)[\s('"]+[^=<>]{0,32}(?:[=<>]|\blike\b)|['"][\s);]*+--[\s+-]*+\Z"""
        r"""|['")\d]\s*+union\s+(?:all\s+)?select\b|\b(?:sleep|benchmark|extractvalue|updatexml)\s*+\(\s*+[\w'"]"""
        r"""|\bwaitfor\s+delay\b|['")]\s*+;\s*+(?:drop|insert|delete|update|exec(?:ute)?|declare)\s""", re.IGNORECASE)),
    (JNDI_ATTACK, re.compile(r"\$\{\s*+jndi\s*+:|\$\{[^{}]{0,64}\$\{[^{}]{0,64}:", re.IGNORECASE)),
    # `ip=1;x --password=1;cat /etc/passwd`: değer `&`e kadar gizlendiği için komut da kayboluyordu.
    # Komut adı yetmez, ardından yol, seçenek ya da adres aranır; parola böyle görünmez.
    (COMMAND_ATTACK, re.compile(
        r"(?:[;|`\n]|&&|\$\()\s*+(?:/(?:usr/)?(?:local/)?s?bin/)?+(?:(?:cat|head|tail|tac|ls|nc|ncat|(?:ba|da|z|k)?sh"
        r"|wget|curl|python[23]?|perl|php|ruby|powershell|ping|chmod|rm|busybox|certutil)\s++(?:-\w|/\w|\.\./|https?:)"
        r"|(?:whoami|ifconfig|ipconfig)\s*+(?:\Z|[;|&)`]))", re.IGNORECASE)),
)
# `UN/**/ION` ve `/*!50000SELECT*/` boşluk yerine yorum koyar. Sürümlü yorumun içi çalışan koddur;
# yalnız işaretleri silinir. Kapanmayan yorum da sona dek eşleşir, yoksa arama karesel sürer.
_SQL_COMMENT = re.compile(r"/\*!\d{0,6}|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z)|\*/")
_JSON_UNICODE = re.compile(r"\\u([0-9a-f]{4})", re.IGNORECASE)


def _value_span(text: str, start: int, separator: str) -> tuple[int, int]:
    """Ayraçtan sonraki gizli değerin başı ve sonu."""
    if separator[-1] in ":Aa":
        for pattern in _QUOTED_VALUES:
            if match := pattern.match(text, start):
                return match.span(1)
        match = _CONTAINER_VALUE.match(text, start) or _BARE_JSON_VALUE.match(text, start)
        return (match or _FORM_VALUE.match(text, start)).span()
    if separator != "=":
        return _NESTED_VALUE.match(text, start).span()
    if match := _ATTRIBUTE_VALUE.match(text, start):
        return match.span(2)
    return _FORM_VALUE.match(text, start).span()


def strip_sql_comments(text: str) -> str:
    """SQL yorumlarını boşlukla değiştirir; kapanmamış yorumun metni aranabilir kalır."""
    return _SQL_COMMENT.sub(
        lambda match: " " if match.group().endswith("*/") or match.group().startswith("/*!") else match.group(), text
    )


def _name_attacks(value: str) -> set[str]:
    """Gizlenecek değerin taşıdığı saldırı türleri."""
    plain = unquote(unquote(value.replace("+", " ")))
    plain = _JSON_UNICODE.sub(lambda match: chr(int(match.group(1), 16)), plain)
    plain = strip_sql_comments(plain)
    return {name for name, pattern in _MASKED_ATTACKS if pattern.search(plain)}


class Masker:
    """Gizli değerleri siler ve ne sildiğinin özetini tutar."""

    __slots__ = ("attacks", "found", "suspicious")

    def __init__(self) -> None:
        self.attacks: set[str] = set()
        self.found = False
        self.suspicious = False

    def note_attacks(self, value: str) -> None:
        """Hiç saklanmayan bir değerdeki (Authorization) Log4Shell ifadesini kaydeder.

        SQL aranmaz: Digest başlığı sıradan bir adresi (`uri="/a?f=Ad eq 'A' and ..."`) tırnak içinde yineler.
        """
        self.attacks |= _name_attacks(value) & {JNDI_ATTACK}

    def _hide(self, value: str) -> str:
        if not value.strip():
            return value  # boş parola alanı kimlik bilgisi değildir
        self.found = True
        if value[0] in "[{":
            value = value.replace('"', "")  # JSON dizisinin kendi tırnağı iz sayılmasın
        if _SUSPICIOUS.search(value) is not None:
            self.suspicious = True
            self.attacks |= _name_attacks(value)
        elif "%0" in value or "\n" in value:  # satır sonu da kabukta komut ayracıdır
            self.attacks |= _name_attacks(value)
        return MASK

    def _hide_group(self, match: re.Match[str]) -> str:
        # Desenin birden çok seçeneği olabilir; değer, eşleşen tek gruptur.
        group = match.lastindex or 1
        start, end = (position - match.start() for position in match.span(group))
        whole = match.group()
        return whole[:start] + self._hide(match.group(group)) + whole[end:]

    def _hide_userinfo(self, match: re.Match[str]) -> str:
        """`://ad:parola@` bölümü. Tek düzenli ifadeyle aramak 16 KB'lık `:a:a:a…` başlığında karesel sürüyordu."""
        authority = match.group(1)
        name, colon, rest = authority.partition(":")
        if not colon or "@" in name:
            return match.group()
        if match.end() == len(match.string):
            hidden, shown = ("", authority) if _PORT.fullmatch(rest) else (authority, "")
        else:
            hidden, at, host = authority.rpartition("@")
            shown = at + host
        return "://" + (self._hide(hidden) if hidden else "") + shown

    def mask(self, text: str) -> str:
        if "://" in text:
            text = _AUTHORITY.sub(self._hide_userinfo, text)
        lowered = text.lower()
        if any(hint in lowered for hint in _SECRET_HINTS):
            for pattern in _SECRETS:
                text = pattern.sub(self._hide_group, text)
        if not any(hint in lowered for hint in _KEY_HINTS):
            return text
        if text.startswith("--"):
            text = _MULTIPART.sub(self._hide_group, text)
        if "<" in text:
            text = _XML.sub(self._hide_group, text)
        parts: list[str] = []
        position = 0
        while match := _PAIR.search(text, position):
            start, end = _value_span(text, match.end(), match.group(1))
            parts += text[position:start], self._hide(text[start:end])
            position = end
        parts.append(text[position:])
        return "".join(parts)


def mask_secrets(text: str) -> str:
    """Çözülmüş metindeki gizli değerleri siler; kodlama açılınca okuyucunun göremediği parola çıkabilir."""
    return Masker().mask(text)


def hide_session_key(name: str, text: str, attack_start: int) -> str:
    """`X-Api-Key: <anahtar>' UNION ...` değerinde baştaki anahtarı siler, saldırıyı bırakır.

    Çerezde ada bakılmaz: her uygulama oturum çerezine başka ad verir (`oturum=`, `PHPSESSID=`).
    `attack_start` ilk saldırı izinin yeridir. Anahtar ondan önce biter; yoksa `a=1+union+select`
    bütünüyle anahtar sanılır ve saldırı kurallardan saklanırdı.
    """
    start = 0
    if name == "cookie":
        start = text.find("=") + 1
    elif name in _PLAIN_HEADERS or (_SECRET_HEADER.search(name) is None and _RANDOM_VALUE.match(text) is None):
        return text  # tanınmayan başlıkta yalnız anahtara benzeyen değer silinir; sürüm numarası kanıttır
    if (match := _LEADING_SECRET.match(text, start)) is None:
        return text
    end = match.end()
    if attack_start < end:
        # İzin önündeki sorgudan çıkış (`1' union`, `1+union`) saldırının parçasıdır.
        end = _BREAKOUT_BEFORE.search(text, start, attack_start).start()
        if end - start < _MIN_SECRET:
            return text
    return f"{text[:start]}{MASK}{text[end:]}"
