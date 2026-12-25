# modules/rules/web_requests.py
"""
Web saldırısı kurallarının ortak zemini: HTTP istekleri, yanıt kodları ve çözülmüş alan değerleri.

Yalnız şifresiz HTTP görünür. Bölünmüş isteğin gövdesi birleştirilmiştir, ama yalnız ilk
1024 baytı okunur.
"""
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from itertools import pairwise
from typing import Any, Final
from urllib.parse import unquote

import config
from modules.app_layer.evidence_masking import mask_evidence, mask_path
from modules.app_layer.http import HttpMessage, escape_text
from modules.rules.http_common import HttpExchange

PATH: Final[str] = "yol"
QUERY: Final[str] = "sorgu"
BODY: Final[str] = "gövde"
USER_AGENT: Final[str] = "istemci kimliği"
HEADER: Final[str] = "başlık"
# Ziyaretçinin düz yazı yazdığı arama alanları; bir adres ya da dosya parametresi değildirler.
SEARCH_NAMES: Final[frozenset[str]] = frozenset({"q", "s", "query", "search", "keyword", "ara", "arama"})
_MASKED: Final[str] = "gizlenen alan"

# İkiden çok kodlama katmanı meşru trafikte de saldırıda da nadirdir; sınır olmazsa
# iç içe kodlanmış bir metin çözücüyü boşuna döndürür.
_MAX_DECODE_ROUNDS: Final[int] = 2
_MAX_SAMPLES: Final[int] = 10
_EXCERPT_BEFORE: Final[int] = 40
_EXCERPT_LENGTH: Final[int] = 160
_MAX_SAMPLE_PATH: Final[int] = 80

_IIS_ESCAPE: Final = re.compile(r"%u([0-9a-f]{4})", re.IGNORECASE)
# `read_http` satır sonlarını kaçışlı yazar; kurallar onları boşluk olarak görmelidir.
_ESCAPED_SPACE: Final = re.compile(r"\\x0[9a-d]")
_MULTIPART_GAP: Final[str] = r"\x0d\x0a\x0d\x0a"
_MULTIPART_END: Final[str] = r"\x0d\x0a--"
_PART_NAME: Final = re.compile(r'\bname="([^"]{1,200})"', re.IGNORECASE)
# Bitiş tırnağı aranmaz: gövde 1024 karakterde kesildiğinde son değer yarım kalır.
_JSON_STRING: Final = re.compile(r'[:\[,]\s*+"((?:[^"\\]|\\.)*+)')
_JSON_ESCAPE: Final = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))")
_JSON_SPACES: Final[dict[str, str]] = {"n": "\n", "r": "\n", "t": " "}


@dataclass(frozen=True, slots=True)
class RequestValue:
    """İsteğin tek bir parçası: yol, sorgu ya da gövde alanı, istemci kimliği."""

    location: str
    name: str
    text: str


@dataclass(frozen=True, slots=True)
class WebRequest:
    """Tek bir HTTP isteği; `status` yanıtı güvenle eşlenemediyse None'dır."""

    epoch_time: float
    src_ip: str
    dst_ip: str
    message: HttpMessage
    values: tuple[RequestValue, ...]
    status: int | None = None

    @property
    def accepted(self) -> bool:
        """Sunucu 2xx döndürdü mü? Saldırının BAŞARISINI göstermez."""
        return self.status is not None and 200 <= self.status < 300


@dataclass(frozen=True, slots=True)
class WebHit:
    """Bir kuralın tek istekte bulduğu iz. `weak`: meşru bir metin de olabilir."""

    request: WebRequest
    technique: str
    sample: str
    weak: bool = False


def decode_url(text: str) -> str:
    """URL kodlamasını (IIS'in %uXXXX biçimi dahil) en çok iki kat çözer."""
    for _ in range(_MAX_DECODE_ROUNDS):
        if "%" not in text:
            break
        text = unquote(_IIS_ESCAPE.sub(lambda match: chr(int(match.group(1), 16)), text), errors="replace")
    return text


def _form_values(text: str, location: str) -> Iterator[RequestValue]:
    """Alanlar ÇÖZÜLMEDEN ayrılır: kodlanmış `&` ve `=` değerin parçasıdır."""
    for field in text.split("&"):
        if not field:
            continue
        name, separator, value = field.replace("+", " ").partition("=")
        if separator:
            yield RequestValue(location, decode_url(name), decode_url(value))
        else:
            yield RequestValue(location, "", decode_url(name))


def _unescape_json(match: re.Match[str]) -> str:
    if match.group(1):
        return chr(int(match.group(1), 16))
    return _JSON_SPACES.get(match.group(2), match.group(2))


def _part_name(header: str) -> str:
    """Çok parçalı gövdede alanın adı; yüklenen dosyanın içeriği alan değeri değildir, adsız kalır."""
    header = header.rpartition(_MULTIPART_END)[2]
    match = None if "filename" in header.lower() else _PART_NAME.search(header)
    return match.group(1) if match else ""


def _body_values(body: str, content_type: str | None) -> Iterator[RequestValue]:
    """Biçim içerikten anlaşılır; Content-Type saldırganın yazdığı bir iddiadır.

    Yalnız ilk karaktere güvenilmez: sunucu `{=1&id=...` gövdesini form olarak okur, bizse JSON
    sanıp saldırıyı görmezdik. Tür başka biçim söylemiyorsa form alanlarına da bakılır.
    """
    structured = list(_structured_values(body))
    yield from structured
    kind = (content_type or "").partition(";")[0].lower()
    if not structured or not any(name in kind for name in ("json", "xml", "multipart")):
        first, separator, rest = _ESCAPED_SPACE.sub("\n", body).partition("&")
        yield from _form_values(rest if structured else first + separator + rest, BODY)


def _structured_values(body: str) -> Iterator[RequestValue]:
    """Çok parçalı, JSON ya da XML gövdenin değerleri; hiçbiri değilse boş."""
    if body.startswith("--"):
        parts = body.split(_MULTIPART_GAP)
        for before, part in pairwise(parts):
            yield RequestValue(BODY, _part_name(before), _ESCAPED_SPACE.sub("\n", part.partition(_MULTIPART_END)[0]))
        return
    text = _ESCAPED_SPACE.sub("\n", body)
    start = text.lstrip()[:1]
    if start in ("{", "["):
        strings = _JSON_STRING.findall(text)
        for string in strings:
            yield RequestValue(BODY, "", _JSON_ESCAPE.sub(_unescape_json, string))
        if strings:
            return
    if start in ("{", "[", "<"):
        # Biçimi bozuk metin form da olabilir; çözülmeden örneğe girse `%70assword=` parolası gizlenmezdi.
        yield RequestValue(BODY, "", decode_url(text))


def _read_values(message: HttpMessage) -> tuple[RequestValue, ...]:
    path, _, query = (message.target or "").partition("?")
    values = [RequestValue(PATH, "", decode_url(path))]
    values += _form_values(query, QUERY)
    if message.body_start:
        values += _body_values(message.body_start, message.content_type)
    if message.user_agent:
        values.append(RequestValue(USER_AGENT, "", message.user_agent))
    # Struts 2 bozuk Content-Type'ı ifade olarak çalıştırır (CVE-2017-5638); olağan değerde ayraç yoktur.
    if message.content_type and "{" in message.content_type:
        values.append(RequestValue(HEADER, "content-type", message.content_type))
    values += (RequestValue(HEADER, name, decode_url(value)) for name, value in message.suspect_headers)
    return tuple(values)


def collect_web_requests(exchanges: Iterable[HttpExchange]) -> list[WebRequest]:
    """HTTP isteklerini zaman sırasında, yanıt kodlarıyla birlikte verir.

    Eşleştirme `pair_exchanges`indir; yanıtı belirsiz istek kodsuz kalır, çünkü yanlış
    kod eksik koddan zararlıdır. Birbirinin aynı ardışık yanıtlar ise KABUL edilir:
    saldırı aracı aynı sayfayı tekrar tekrar alır, atılsaydı denemelerin çoğu kodsuz kalırdı.
    """
    return [
        WebRequest(
            exchange.epoch_time, exchange.client_ip, exchange.server_ip, exchange.request,
            _read_values(exchange.request), exchange.response.status if exchange.response is not None else None,
        )
        for exchange in exchanges if exchange.request is not None
    ]


def is_prose(text: str, position: int) -> bool:
    """İz, uzun bir düz yazının içinde mi? (yorum, blog gönderisi, destek kaydı)"""
    return len(text[:position].split()) >= config.WEB_PROSE_WORD_COUNT


def _sample_path(request: WebRequest) -> str:
    """Örnekte gösterilen yol; maske kesmeden ÖNCE uygulanır, yarım kalan anahtar tanınmazdı."""
    return mask_path(mask_evidence((request.message.target or "").partition("?")[0]))[:_MAX_SAMPLE_PATH]


def make_hit(
    request: WebRequest, value: RequestValue, position: int, technique: str, *, weak: bool = False
) -> WebHit:
    """Bulunan izin çevresinden kısa, güvenle gösterilebilir bir örnek alır."""
    # Çözme parolayı ve denetim karakterlerini açığa çıkarabilir; örnek yeniden maskelenir ve
    # kaçışlanır. Maske BÜTÜN metne uygulanır: örnek komutun ortasından başlarsa parola tanınmaz.
    mask = (lambda text: mask_path(mask_evidence(text))) if value.location == PATH else mask_evidence
    text = mask(value.text)
    if text != value.text:
        position = min(position, len(mask(value.text[:position])))
    start = max(0, position - _EXCERPT_BEFORE)
    excerpt = escape_text(text[start:start + _EXCERPT_LENGTH])[:_EXCERPT_LENGTH]
    path = _sample_path(request)
    return WebHit(request, technique, f"{request.message.method} {path} [{value.location}] {excerpt}", weak)


def make_masked_hit(request: WebRequest, attack: str) -> WebHit | None:
    """Rapora yazılmayan bir değerde (parola alanı) görülen saldırı; değer gösterilmez."""
    if attack not in request.message.masked_attacks:
        return None
    path = _sample_path(request)
    return WebHit(request, "Parola alanında (değer gizlendi)", f"{request.message.method} {path} [{_MASKED}] ***")


def group_hits(
    requests: Iterable[WebRequest], inspect: Callable[[WebRequest], WebHit | None]
) -> dict[tuple[str, str], list[WebHit]]:
    """`inspect`in iz bulduğu istekleri (kaynak, hedef) başına toplar."""
    groups: dict[tuple[str, str], list[WebHit]] = defaultdict(list)
    for request in requests:
        if (hit := inspect(request)) is not None:
            groups[(request.src_ip, request.dst_ip)].append(hit)
    return dict(groups)


def hit_evidence(hits: list[WebHit]) -> dict[str, Any]:
    """Web kurallarının ortak kanıt alanları; `hits` zaman sırasındadır ve boş değildir."""
    statuses = Counter(hit.request.status for hit in hits if hit.request.status is not None)
    return {
        "request_count": len(hits),
        "success_status_count": sum(hit.request.accepted for hit in hits),
        "response_statuses": [f"{status} ({count} kez)" for status, count in sorted(statuses.items())][:_MAX_SAMPLES],
        "attack_techniques": sorted({hit.technique for hit in hits}),
        "web_hosts": sorted({hit.request.message.host for hit in hits if hit.request.message.host})[:_MAX_SAMPLES],
        "sampled_requests": list(dict.fromkeys(hit.sample for hit in hits))[:_MAX_SAMPLES],
        "first_seen_epoch": hits[0].request.epoch_time,
        "last_seen_epoch": hits[-1].request.epoch_time,
    }
