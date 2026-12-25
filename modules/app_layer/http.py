# modules/app_layer/http.py
"""
Automated PCAP Forensic Analysis Tool - HTTP/1.x okuma.

Bir TCP yükü istek ya da yanıtla başlıyorsa alanlarını çıkarır; birden çok parçaya bölünmüş
mesajı `http_streams` birleştirip buraya verir. Port şartı yok:
zararlı yazılım HTTP'yi çoğu zaman 80 dışındaki portlarda konuşur.

Girdi saldırganın denetimindedir. Hiçbir bayt dizisi istisna fırlatmaz, bütün
taramalar sabit bir sınırla biter ve metinler kaçışlı saklanır.

PAROLA GÜVENLİĞİ: kimlik bilgisi taşıyan başlıkların değeri hiç saklanmaz, hedef ve
gövdedeki parola/token değerleri `***` olur. Rapor başkalarıyla paylaşılır; şüphelinin
ya da kurbanın parolası oraya düşmemeli. Tanınmayan bir alan adıyla gönderilen parola
maskelenemez, bu yüzden alan adı listesi bilerek geniştir.
"""
import re
from dataclasses import dataclass
from urllib.parse import unquote, unquote_to_bytes

# Yaygın sunucular 8-16 KB'tan uzun başlığı reddeder; gerisi HTTP değil, tuzaktır.
MAX_HEAD = 16_384
_MAX_TARGET = 2048
MAX_BODY = 1024
# DNS adı en çok 253 karakterdir; port için pay bırakıldı.
_MAX_HOST = 262
# Gerçek tarayıcılar 300'ün altında; Shellshock/Log4j denemeleri de buraya sığar.
_MAX_USER_AGENT = 512
_MAX_CONTENT_TYPE = 128
_MAX_FILENAME = 255
# 18 basamak int64'e sığar; daha uzunu uydurmadır ve dışa aktarımı bozabilir.
_MAX_LENGTH_DIGITS = 18
_MAGIC_LENGTH = 8

_REQUEST_START = re.compile(rb"([A-Z][A-Z_-]{2,19}) +")
_REQUEST_VERSION = re.compile(rb"[ \t]+HTTP/1\.\d[ \t]*\r?\Z")
_RESPONSE_START = re.compile(rb"HTTP/1\.\d +(\d{3})(?=[ \t\r\n]|\Z)")
# İstek satırı pakete sığmadığında sürüm görülemez; yalnız bilinen yöntem kabul edilir.
_COMMON_METHODS = frozenset({
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"PROPFIND",
})
_TARGET_STARTS = (b"/", b"http://", b"https://")
_HEAD_END = re.compile(rb"\n\r?\n")
_CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}[ \t]*(?:;[^\r\n]{0,128})?\r?\n")
_STORED_HEADERS = frozenset({
    b"host", b"user-agent", b"content-type", b"content-length", b"content-disposition", b"transfer-encoding",
})
# Cookie burada yok: neredeyse her istekte var, "açıkta parola" anlamına gelmez.
# Değeri yine de saklanmaz.
# Saldırı yükü taşıyabilen diğer başlıkların DEĞERİ yalnız bu izlerden biri varsa saklanır:
# çerez ve özel başlıklar oturum anahtarı taşır, rapora girmemelidir.
_ATTACK_HINT = re.compile(
    rb"""\$\{|%24%7b|/\*|\(\)\s*\{|\b(?:union|select|sleep|benchmark|waitfor|extractvalue|updatexml)\b"""
    rb"""|(?:['"\d)]|%27|%22)(?:[\s)+]|%20){0,16}+(?:and|or|xor|order|;|%3b|\|\|)(?:[\s+(]|%20)|['"][\s);]{0,16}+--""",
    re.IGNORECASE,
)
_MAX_SUSPECT_HEADERS = 8
_MAX_SUSPECT_VALUE = 512
_CREDENTIAL_HEADERS = frozenset({b"authorization", b"proxy-authorization"})
_EXTENDED_FILENAME = re.compile(r"(?<![\w*-])filename\*\s*=\s*\"?([\w-]*)'[^']*'([^;\"]+)", re.IGNORECASE)
_FILENAME = re.compile(r'(?<![\w*-])filename\s*=\s*(?:"((?:[^"\\]|\\.)*+)|([^;"]+))', re.IGNORECASE)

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
_USERINFO = re.compile(r"://(?!\[)([^/?#\s&@]*:(?!\d{0,5}\Z)[^/?#\s&]*)(?:@|\Z)")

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
_MASK = "***"

# Adı parola alanına benzemeyen gizli değerler: adres içindeki oturum anahtarı, tek kullanımlık
# bağlantı, komut satırındaki parola ve ad/değer nitelikleri ayrı yazılmış XML.
_SPACE = r"(?:\s|\+|%(?:25)*20)"
_SECRETS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    r"[;?&]\w{0,16}sess(?:ion)?_?id=([^&?\#;/\s]+)",
    r"/(?:[\w-]{0,24}(?:reset|recover|verify|activat|confirm|invit|magic|unsubscribe)[\w-]{0,24})"
    r"/((?=[A-Za-z_-]*\d)[\w.~-]{8,})",
    r"\b(?:mysql\w*|mariadb|sshpass)\b[^|;&]{0,120}?" + _SPACE + r"-p([^\s'\"|;&%+]+)",
    r"\b(?:curl|wget)\b[^|;&]{0,200}?" + _SPACE + r"(?:-u|--user)(?:" + _SPACE + r"|=)*"
    r"[^\s:|;&%+]{1,64}:([^\s'\"|;&%+]+)",
    r"""name=["'][^"'<>]{0,64}?""" + _KEY + r"""[^"'<>]{0,64}["'][^<>]{0,64}?value=["']([^"'<>]+)""",
))
_SECRET_HINTS = ("sess", "reset", "recover", "verify", "activat", "confirm", "invit", "magic", "unsubscribe",
                 " -", "+-", "20-", "value=")


@dataclass(frozen=True, slots=True)
class HttpMessage:
    """Tek paketten okunan HTTP başlığı. Pakette olmayan ya da yarım kalan alan None'dır."""
    is_response: bool
    method: str | None = None
    target: str | None = None
    host: str | None = None
    user_agent: str | None = None
    status: int | None = None
    content_type: str | None = None
    content_length: int | None = None
    # Yalnız istekte dolar; yanıt gövdesi başkasının verisidir ve kuralların işine yaramaz.
    body_start: str = ""
    # Yalnız yanıtta dolar. Sıkıştırılmış gövde açılmaz (zip bombası), gzip imzası görünür.
    body_magic: bytes = b""
    disposition_filename: str | None = None
    has_credentials: bool = False
    masked_value_suspicious: bool = False
    # Saldırı izi taşıyan diğer başlıklar (ad, değer): Cookie, Referer, X-Forwarded-For...
    suspect_headers: tuple[tuple[str, str], ...] = ()


def escape_text(text: str) -> str:
    """Görünmeyen karakterleri kaçışlı yazar: uçbirim kodu ya da yön değiştirici kanıtı sahteleyemesin."""
    if text.isprintable():
        return text
    return "".join(
        char if char.isprintable()
        else f"\\x{ord(char):02x}" if ord(char) < 0x100
        else f"\\u{ord(char):04x}" if ord(char) < 0x10000
        else f"\\U{ord(char):08x}"
        for char in text
    )


def decode_text(raw: bytes, limit: int) -> str:
    """Baytı en çok `limit` karakterlik, güvenle gösterilebilir metne çevirir."""
    return escape_text(raw[:limit].decode("utf-8", "backslashreplace"))[:limit]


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


class _Masker:
    """Gizli değerleri siler ve ne sildiğinin özetini tutar."""

    __slots__ = ("found", "suspicious")

    def __init__(self) -> None:
        self.found = False
        self.suspicious = False

    def _hide(self, value: str) -> str:
        if not value.strip():
            return value  # boş parola alanı kimlik bilgisi değildir
        self.found = True
        if value[0] in "[{":
            value = value.replace('"', "")  # JSON dizisinin kendi tırnağı iz sayılmasın
        self.suspicious = self.suspicious or _SUSPICIOUS.search(value) is not None
        return _MASK

    def _hide_group(self, match: re.Match[str]) -> str:
        start, end = (position - match.start() for position in match.span(1))
        whole = match.group()
        return whole[:start] + self._hide(match.group(1)) + whole[end:]

    def mask(self, text: str) -> str:
        if "://" in text:
            text = _USERINFO.sub(self._hide_group, text)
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
    return _Masker().mask(text)


def _read_suspect_headers(head: bytes) -> tuple[tuple[str, str], ...]:
    """Saldırı izi taşıyan başlıklar. Çerezin yalnız izi taşıyan parçası alınır."""
    found = []
    for line in head.split(b"\n")[1:]:
        name, _, value = line.partition(b":")
        name = name.strip().lower()
        if name in _STORED_HEADERS or name in _CREDENTIAL_HEADERS:
            continue
        # Sorguyu bölen `;` çerez ayracıdır; değer ancak ardından yeni bir `ad=` geliyorsa biter.
        parts = re.split(rb";\s*(?=[\w.-]{1,64}=)", value) if name == b"cookie" else [value]
        for part in parts:
            # Kodlanmış boşluk ("%20union") sözcük sınırını gizler; çözülmüş hali de aranır.
            if _ATTACK_HINT.search(part) is None and (
                b"%" not in part or _ATTACK_HINT.search(unquote_to_bytes(part)) is None
            ):
                continue
            text = part.strip()[:_MAX_SUSPECT_VALUE].decode("utf-8", "backslashreplace")
            found.append((decode_text(name, 64), escape_text(mask_secrets(text))[:_MAX_SUSPECT_VALUE]))
            if len(found) >= _MAX_SUSPECT_HEADERS:
                return tuple(found)
    return tuple(found)


def body_shortfall(payload: bytes | bytearray) -> int:
    """Mesajın kurallara gereken kısmı için daha kaç bayt gerekiyor? 0 ya da eksi: yeterli.

    Başlık bitmediyse uzunluk bilinemez, en az bir bayt istenir.
    """
    boundary = _HEAD_END.search(payload, 0, MAX_HEAD)
    if boundary is None:
        return 1 if len(payload) < MAX_HEAD else 0
    headers, _ = _read_headers(bytes(payload[:boundary.start()]), complete=True)
    is_response = payload.startswith(b"HTTP/")
    if is_response and payload[9:12] in (b"204", b"304"):
        return 0
    have = len(payload) - boundary.end()
    wanted = _MAGIC_LENGTH if is_response else MAX_BODY
    if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
        return 0 if payload.endswith(b"0\r\n\r\n") else wanted + 16 - have
    length = headers.get(b"content-length", b"")
    if not length.isdigit() or len(length) > _MAX_LENGTH_DIGITS:
        return wanted - have if is_response and not length and have == 0 and payload[9:10] == b"2" else 0
    return min(int(length), wanted) - have


def _read_headers(head: bytes, complete: bool) -> tuple[dict[bytes, bytes], bool]:
    """Saklanan başlıklar ve kimlik bilgisi başlığı görülüp görülmediği."""
    headers: dict[bytes, bytes] = {}
    has_credentials = False
    lines = head.split(b"\n")
    last = len(lines) - 1
    for index in range(1, len(lines)):
        name, _, value = lines[index].partition(b":")
        name = name.strip().lower()
        if name in _STORED_HEADERS:
            # Paket sınırında kesilen satır yarım bir ad verir; yanlış kanıttansa boş kalır.
            if complete or index != last:
                headers.setdefault(name, value.strip())
        elif name in _CREDENTIAL_HEADERS and value.strip():
            has_credentials = True
    return headers, has_credentials


def _read_filename(raw: bytes | None) -> str | None:
    if raw is None:
        return None
    # Uzun bir parametre dosya adını sınırın dışına itebilir; ad için pay bırakıldı.
    text = raw[:MAX_BODY].decode("utf-8", "backslashreplace")
    if match := _EXTENDED_FILENAME.search(text):
        try:
            name = unquote(match.group(2).strip(), encoding=match.group(1) or "utf-8", errors="backslashreplace")
        except (LookupError, ValueError, TypeError):  # uydurma karakter kümesi
            name = match.group(2).strip()
    elif match := _FILENAME.search(text):
        name = match.group(1).replace('\\"', '"') if match.group(1) is not None else match.group(2).strip()
    else:
        return None
    return escape_text(name)[:_MAX_FILENAME] or None


def _read_request_line(payload: bytes) -> tuple[bytes, bytes] | None:
    """(yöntem, ham hedef); satır HTTP/1.x isteği değilse None."""
    match = _REQUEST_START.match(payload)
    if match is None:
        return None
    line_end = payload.find(b"\n", match.end(), MAX_HEAD)
    line = payload[match.end():line_end if line_end >= 0 else MAX_HEAD]
    # Sürüm sondan aranır: saldırı araçları hedefte kodlanmamış boşluk bırakır.
    version = _REQUEST_VERSION.search(line, max(0, len(line) - 32))
    if version is not None:
        target = line[:version.start()]
        return (match.group(1), target) if target else None
    # Uzun hedef (ör. SQL injection) ilk pakete sığmayabilir; satır sonu yoksa eldeki kadarı alınır.
    if line_end < 0 and match.group(1) in _COMMON_METHODS and line.startswith(_TARGET_STARTS):
        return match.group(1), line
    return None


def read_http(payload: bytes) -> HttpMessage | None:
    """Yük HTTP/1.x istek ya da yanıtıyla başlıyorsa alanlarını, değilse None döndürür."""
    # Milyonlarca şifreli pakette çağrılır: ilk bayt büyük harf değilse hemen çık.
    if not payload or not 65 <= payload[0] <= 90:
        return None
    response = _RESPONSE_START.match(payload)
    request = None if response else _read_request_line(payload)
    if response is None and request is None:
        return None

    boundary = _HEAD_END.search(payload, 0, MAX_HEAD)
    head = payload[:boundary.start() if boundary else MAX_HEAD]
    headers, has_credentials = _read_headers(head, complete=boundary is not None)
    body = payload[boundary.end():boundary.end() + MAX_BODY + _MAX_TARGET] if boundary else b""
    if b"chunked" in headers.get(b"transfer-encoding", b"").lower() and (chunk := _CHUNK_SIZE.match(body)):
        body = body[chunk.end():]  # yoksa dosya imzası yerine parça uzunluğu okunurdu

    def text(name: bytes, limit: int) -> str | None:
        value = headers.get(name)
        return decode_text(value, limit) if value else None

    length = headers.get(b"content-length", b"")
    masker = _Masker()
    target = body_start = None
    if request is not None:
        target = escape_text(masker.mask(request[1][:_MAX_TARGET].decode("utf-8", "backslashreplace")))[:_MAX_TARGET]
        body_start = escape_text(masker.mask(body[:MAX_BODY].decode("utf-8", "backslashreplace")))
    return HttpMessage(
        is_response=response is not None,
        method=request[0].decode("ascii") if request else None,
        target=target,
        host=text(b"host", _MAX_HOST),
        user_agent=mask_secrets(agent) if (agent := text(b"user-agent", _MAX_USER_AGENT)) else None,
        status=int(response.group(1)) if response else None,
        content_type=text(b"content-type", _MAX_CONTENT_TYPE),
        content_length=int(length) if length.isdigit() and len(length) <= _MAX_LENGTH_DIGITS else None,
        body_start=body_start or "",
        body_magic=body[:_MAGIC_LENGTH] if response else b"",
        disposition_filename=_read_filename(headers.get(b"content-disposition")),
        has_credentials=has_credentials or masker.found,
        masked_value_suspicious=masker.suspicious,
        suspect_headers=_read_suspect_headers(head) if request else (),
    )
