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
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import unquote, unquote_to_bytes

from modules.app_layer.secret_masking import Masker, hide_session_key, mask_secrets

# Yaygın sunucular 8-16 KB'tan uzun başlığı reddeder; gerisi HTTP değil, tuzaktır.
MAX_HEAD = 16_384
# Sunucular 8 KB'a kadar adres kabul eder. 2 KB'ta kesmek, önüne dolgu konan saldırıyı saklıyordu.
_MAX_TARGET = 8192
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
_MAX_TRACKED_BODY = 65_536

_REQUEST_START = re.compile(rb"([A-Z][A-Z_-]{2,19}) +")
_REQUEST_VERSION = re.compile(rb"[ \t]+HTTP/1\.\d[ \t]*\r?\Z")
_RESPONSE_START = re.compile(rb"HTTP/1\.\d +(\d{3})(?=[ \t\r\n]|\Z)")
# İstek satırı pakete sığmadığında sürüm görülemez; yalnız bilinen yöntem kabul edilir.
_COMMON_METHODS = frozenset({
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"PROPFIND",
})
_TARGET_STARTS = (b"/", b"http://", b"https://")
_HEAD_END = re.compile(rb"\n\r?\n")
_CHUNK_SIZE = re.compile(rb"(?:\r?\n)?([0-9A-Fa-f]{1,8})[ \t]*(?:;[^\r\n]{0,128})?\r?\n")
# Gövdenin maskeleme ve kesme için okunan ham kısmı.
_BODY_READ = MAX_BODY + 2048
_COMPRESSED = frozenset({b"gzip", b"x-gzip", b"deflate"})
# Sunucular listeyi sondan başa açar; bundan uzun liste yalnız denetimi atlatmak içindir.
_MAX_ENCODINGS = 4
# Sıkıştırılmış yanıtın ilk 8 baytı ancak başlığı ve ilk blok gelince açılabilir.
_COMPRESSED_MAGIC_READ = 512
_FOLDED_LINE = re.compile(rb"\r?\n[ \t]+")
_STORED_HEADERS = frozenset({
    b"host", b"user-agent", b"content-type", b"content-length", b"content-disposition", b"transfer-encoding",
    b"content-encoding",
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
_ATTACK_HINT_TEXT = re.compile(_ATTACK_HINT.pattern.decode(), re.IGNORECASE)
_BREAKOUT_BEFORE = re.compile(r"\w?[^\w]*\Z")
# Küçük tutulursa zararsız `${a}` başlıkları asıl saldırıyı listenin dışına iter.
_MAX_SUSPECT_HEADERS = 64
_MAX_SUSPECT_VALUE = 512
# Zaten saklanan başlıkların okunan uzunluğu; izi bunun ötesinde olan başlık ayrıca saklanır.
_READ_LENGTHS = {b"user-agent": _MAX_USER_AGENT, b"content-type": _MAX_CONTENT_TYPE, b"host": _MAX_HOST}
_CREDENTIAL_HEADERS = frozenset({b"authorization", b"proxy-authorization"})
_EXTENDED_FILENAME = re.compile(r"(?<![\w*-])filename\*\s*=\s*\"?([\w-]*)'[^']*'([^;\"]+)", re.IGNORECASE)
_FILENAME = re.compile(r'(?<![\w*-])filename\s*=\s*(?:"((?:[^"\\]|\\.)*+)|([^;"]+))', re.IGNORECASE)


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
    # İsteğin bakılmayan bir kısmı var (uzun gövde, adres ya da başlık); rapora yazılır.
    body_cut: bool = False
    # Yalnız yanıtta dolar; `Content-Encoding` açıldıktan sonraki ilk baytlar.
    body_magic: bytes = b""
    disposition_filename: str | None = None
    has_credentials: bool = False
    masked_value_suspicious: bool = False
    # Gizlenen değerde görülen saldırı türleri; değerin kendisi hiçbir yerde saklanmaz.
    masked_attacks: tuple[str, ...] = ()
    # Saldırı izi taşıyan diğer başlıklar (ad, değer): Cookie, Referer, X-Forwarded-For...
    suspect_headers: tuple[tuple[str, str], ...] = ()
    # Yanıt beklemeden aynı pakette gönderilen sonraki mesajlar (pipelining).
    followers: tuple[HttpMessage, ...] = ()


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


def _cut_around_attacks(text: str) -> Iterator[str]:
    """Uzun değerin iz taşıyan bölümleri. Yalnız başı ya da ilk izi almak, dolgunun ardındaki saldırıyı saklardı."""
    if len(text) <= _MAX_SUSPECT_VALUE:
        yield text
        return
    end = 0
    while (match := _ATTACK_HINT_TEXT.search(text, end)) is not None:
        # Sorgudan çıkış izi (`1' union`) kalsın; daha öncesi oturum anahtarı olabilir.
        start = _BREAKOUT_BEFORE.search(text, max(end, match.start() - 12), match.start()).start()
        end = start + _MAX_SUSPECT_VALUE
        yield text[start:end]
    if not end:
        yield text[:_MAX_SUSPECT_VALUE]


def _count_hints(text: str) -> int:
    return sum(1 for _ in _ATTACK_HINT_TEXT.finditer(text))


def _read_suspect_headers(head: bytes, masker: Masker) -> tuple[tuple[str, str], ...]:
    """Saldırı izi taşıyan başlıklar. Çerezin yalnız izi taşıyan parçası alınır."""
    found = []
    seen = set()
    lines = _unfold(head).split(b"\n")[1:]
    if _FOLDED_LINE.search(head) is not None:
        # Standart, bölünen satırı boşlukla birleştirir; kimi sunucu ise boşluğu da atar ve
        # `${jn` + `di:ldap` bütünleşir. İkisi de aranır.
        lines += _FOLDED_LINE.sub(b"", head).split(b"\n")[1:]
        lines = list(dict.fromkeys(lines))
    for line in lines:
        name, _, value = line.partition(b":")
        name = name.strip().lower()
        if name in _CREDENTIAL_HEADERS:
            masker.note_attacks(value.decode("utf-8", "backslashreplace"))
            continue
        # Yalnız ilk User-Agent saklanır; ikincisi sıradan bir başlık gibi aranır.
        read = _READ_LENGTHS.get(name, 0) if name not in seen else 0
        seen.add(name)
        if read and len(value.strip()) <= read:
            continue
        # Sorguyu bölen `;` çerez ayracıdır; değer ancak ardından yeni bir `ad=` geliyorsa biter.
        parts = re.split(rb";\s*(?=[\w.-]{1,64}=)", value) if name == b"cookie" else [value]
        for part in parts:
            # Kodlanmış boşluk ("%20union") sözcük sınırını gizler; çözülmüş hali de aranır.
            if _ATTACK_HINT.search(part) is None and (
                b"%" not in part or _ATTACK_HINT.search(unquote_to_bytes(part)) is None
            ):
                continue
            if len(part) > _MAX_SUSPECT_VALUE and b"%" in part:
                part = unquote_to_bytes(part)
            header = decode_text(name, 64)
            text = part.strip().decode("utf-8", "backslashreplace")
            # `%7C%7Csleep` ham halde sözcük sınırı taşımaz: izin yeri ancak çözülmüş metinde bulunur.
            if "%" in text and _count_hints(unquote(text)) > _count_hints(text):
                text = unquote(text, errors="backslashreplace")
            attack = _ATTACK_HINT_TEXT.search(text)
            text = masker.mask(hide_session_key(header, text, attack.start() if attack else len(text)))
            # Maske bütün metne uygulandıktan SONRA kesilir: yarım kalan `password:` sözcüğü tanınmazdı.
            for piece in _cut_around_attacks(text):
                found.append((header, escape_text(piece)[:_MAX_SUSPECT_VALUE]))
                if len(found) >= _MAX_SUSPECT_HEADERS:
                    return tuple(found)
    return tuple(found)


def _unfold(head: bytes) -> bytes:
    """Satır katlamasını (boşlukla başlayan devam satırı) tek satıra çevirir."""
    return _FOLDED_LINE.sub(b" ", head) if b"\n " in head or b"\n\t" in head else head


def _skip_blank_lines(payload: bytes | bytearray) -> int:
    """İstekten önceki boş satırların uzunluğu; sunucular bunları yok sayar (RFC 9112 2.2)."""
    return len(payload) - len(payload.lstrip(b"\r\n")) if payload[:1] in (b"\r", b"\n") else 0


def _read_chunks(body: bytes, limit: int) -> tuple[bytes, int | None]:
    """(parça başlıkları çıkarılmış ilk `limit` bayt, gövdenin bittiği yer ya da None)."""
    data = bytearray()
    offset = 0
    while len(data) < limit and (head := _CHUNK_SIZE.match(body, offset)):
        size = int(head.group(1), 16)
        if not size:
            end = body.find(b"\n", head.end())  # son boş satır
            return bytes(data), end + 1 if end >= 0 else None
        data += body[head.end():min(head.end() + size, head.end() + limit - len(data))]
        offset = head.end() + size
    return bytes(data), None


def measure_http(payload: bytes | bytearray) -> tuple[int, int | None]:
    """(mesajın kurallara gereken kısmı için eksik bayt, mesajın toplam uzunluğu).

    Eksik 0 ya da eksiyse mesaj okunabilir. Başlık bitmediyse uzunluk bilinemez ve en az
    bir bayt istenir. Mesajın nerede bittiği bilinmiyorsa uzunluk None'dır.
    """
    skipped = _skip_blank_lines(payload)
    boundary = _HEAD_END.search(payload, skipped, skipped + MAX_HEAD)
    if boundary is None:
        return (1 if len(payload) - skipped < MAX_HEAD else 0), None
    head_end = boundary.end()
    headers, _ = _read_headers(bytes(payload[skipped:boundary.start()]), complete=True)
    is_response = payload.startswith(b"HTTP/", skipped)
    status = bytes(payload[skipped + 9:skipped + 12])
    if is_response and (status in (b"204", b"304") or status[:1] == b"1"):
        return 0, head_end
    have = len(payload) - head_end
    wanted = MAX_BODY
    if is_response:
        wanted = _COMPRESSED_MAGIC_READ if _read_encodings(headers) else _MAGIC_LENGTH
    if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
        data, end = _read_chunks(bytes(payload[head_end:]), wanted)
        if end is not None:
            return 0, head_end + end
        return int(len(data) < wanted), None
    length = headers.get(b"content-length", b"")
    if not length.isdigit() or len(length) > _MAX_LENGTH_DIGITS:
        if not is_response:
            return 0, head_end
        return (wanted if not length and not have and status[:1] == b"2" else 0), None
    # Uzun indirmenin bittiği yer izlenmez: her paketine bakmak ayrıştırmayı yavaşlatır,
    # sonraki yanıt ise zaten kendi satırıyla tanınır.
    is_long = is_response and int(length) > _MAX_TRACKED_BODY
    return min(int(length), wanted) - have, None if is_long else head_end + int(length)


def _read_headers(head: bytes, complete: bool) -> tuple[dict[bytes, bytes], bool]:
    """Saklanan başlıklar ve kimlik bilgisi başlığı görülüp görülmediği."""
    headers: dict[bytes, bytes] = {}
    has_credentials = False
    lines = _unfold(head).split(b"\n")
    last = len(lines) - 1
    for index in range(1, len(lines)):
        name, _, value = lines[index].partition(b":")
        name = name.strip().lower()
        if name in _STORED_HEADERS:
            # Paket sınırında kesilen satır yarım bir ad verir; yanlış kanıttansa boş kalır.
            if complete or index != last:
                value = value.strip()
                if name == b"content-encoding" and name in headers:
                    headers[name] += b"," + value  # aynı başlığın yinelenmesi tek listedir
                else:
                    headers.setdefault(name, value)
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


def _read_encodings(headers: dict[bytes, bytes]) -> list[bytes]:
    """`Content-Encoding` listesi, uygulanma sırasıyla; hiçbir şey yapmayan `identity` hariç."""
    names = (name.strip().lower() for name in headers.get(b"content-encoding", b"").split(b","))
    return [name for name in names if name and name != b"identity"]


def _decode_body(body: bytes, encodings: list[bytes]) -> tuple[bytes, bool]:
    """(açılmış gövdenin başı, tamamı açılabildi mi)."""
    if len(encodings) > _MAX_ENCODINGS or not _COMPRESSED.issuperset(encodings):
        return body, not body
    for _ in encodings:
        body = _decompress(body)
    return body, True


def _decompress(body: bytes) -> bytes:
    """Gövdenin açılmış başı. Çıktı sınırlıdır: zip bombası belleği dolduramaz."""
    for window in (zlib.MAX_WBITS | 32, -zlib.MAX_WBITS):  # gzip/zlib, sonra başlıksız deflate
        try:
            return zlib.decompressobj(window).decompress(body, _BODY_READ) or body
        except zlib.error:
            continue
    return body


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


def has_start_line(payload: bytes | bytearray) -> bool:
    """Yük okunabilir bir istek ya da yanıt satırıyla mı başlıyor? (`read_http`ten ucuz)"""
    return _RESPONSE_START.match(payload) is not None or _read_request_line(payload) is not None


def read_http(payload: bytes) -> HttpMessage | None:
    """Yük HTTP/1.x istek ya da yanıtıyla başlıyorsa alanlarını, değilse None döndürür."""
    # Milyonlarca şifreli pakette çağrılır: ilk bayt büyük harf değilse hemen çık.
    if payload[:1] in (b"\r", b"\n"):
        payload = payload[_skip_blank_lines(payload):]
    if not payload or not 65 <= payload[0] <= 90:
        return None
    response = _RESPONSE_START.match(payload)
    request = None if response else _read_request_line(payload)
    if response is None and request is None:
        return None

    boundary = _HEAD_END.search(payload, 0, MAX_HEAD)
    head = payload[:boundary.start() if boundary else MAX_HEAD]
    headers, has_credentials = _read_headers(head, complete=boundary is not None)
    body = payload[boundary.end():] if boundary else b""
    if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
        # Yoksa dosya imzası yerine parça uzunluğu okunur, bölünen anahtar kelime görünmezdi.
        body = _read_chunks(body, _BODY_READ)[0] or body
    body = body[:_BODY_READ]
    body, is_decoded = _decode_body(body, _read_encodings(headers))

    def text(name: bytes, limit: int) -> str | None:
        value = headers.get(name)
        return decode_text(value, limit) if value else None

    raw_length = headers.get(b"content-length", b"")
    length = int(raw_length) if raw_length.isdigit() and len(raw_length) <= _MAX_LENGTH_DIGITS else None
    masker = Masker()
    # Ayrı tutulur: çerezdeki oturum anahtarı "açıkta parola" sayılmaz.
    header_masker = Masker()
    suspect_headers = _read_suspect_headers(head, header_masker) if request else ()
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
        content_type=mask_secrets(kind) if (kind := text(b"content-type", _MAX_CONTENT_TYPE)) else None,
        content_length=length,
        body_start=body_start or "",
        body_cut=request is not None and (
            not is_decoded or max(length or 0, len(body)) > MAX_BODY or len(request[1]) > _MAX_TARGET
            or len(suspect_headers) >= _MAX_SUSPECT_HEADERS
        ),
        body_magic=body[:_MAGIC_LENGTH] if response else b"",
        disposition_filename=_read_filename(headers.get(b"content-disposition")),
        has_credentials=has_credentials or masker.found,
        masked_value_suspicious=masker.suspicious,
        masked_attacks=tuple(sorted(masker.attacks | header_masker.attacks)),
        suspect_headers=suspect_headers,
    )
