# modules/app_layer/kerberos.py
"""
Automated PCAP Forensic Analysis Tool - Kerberos KDC mesajları (TCP/UDP 88).

Bilet ve şifreli içerik SAKLANMAZ (ikisi de çevrimdışı parola kırmaya yarar); yalnız mesaj
türü, hata kodu, adlar ve şifreleme türleri döner.

Bölünmüş TCP mesajını `message_streams` birleştirir. Kayıtta kalanı eksikse TGS-REQ'te
bilet istek gövdesinden ÖNCE geldiği için servis adı boş döner. TGS-REP'te ad ve bilet
şifrelemesi baştadır; kural bu yüzden yanıta bakar.
"""
from dataclasses import dataclass

from modules.app_layer.dns_header import escape_text

_SEQUENCE, _INTEGER, _GENERAL_STRING = 0x30, 0x02, 0x1B
_CONTEXT = 0xA0  # [n] etiketi: 0xA0 | n
_TICKET = 0x61
_VERSION = 5
_LENGTH_PREFIX = 4  # yalnız TCP
_MIN_LENGTH = 10
_MAX_FIELDS = 16
_MAX_PADATA = 32
_MAX_ETYPES = 16
_MAX_NAME_PARTS = 8
_MAX_NAME_BYTES = 256

# Uygulama etiketi -> (ad, msg-type, pvno alanı, msg-type alanı)
_MESSAGES = {
    0x6A: ("AS-REQ", 10, 1, 2),
    0x6B: ("AS-REP", 11, 0, 1),
    0x6C: ("TGS-REQ", 12, 1, 2),
    0x6D: ("TGS-REP", 13, 0, 1),
    0x7E: ("KRB-ERROR", 30, 0, 1),
}
# Kimliğin kanıtlandığı ön kimlik türleri: şifreli zaman, akıllı kart (yeni ve eski),
# FAST zırhı ve onun içindeki şifreli sınama. PA-PAC-REQUEST (128) gibi türler kanıt değildir.
_PROOF_PADATA = frozenset({2, 14, 16, 136, 138})

type Span = tuple[int, int]


@dataclass(frozen=True, slots=True)
class KerberosMessage:
    """KDC isteği, yanıtı ya da hatası; mesajda olmayan ya da okunamayan ad boştur."""

    message_type: str
    error_code: int | None
    client_name: str
    service_name: str
    realm: str
    requested_etypes: tuple[int, ...]  # istekte, istemcinin tercih sırasıyla
    ticket_etype: int | None  # yanıtta, servis hesabının anahtarıyla şifrelenen bilet
    reply_etype: int | None  # yanıtta, istemciye özgü bölüm (AS-REP'te kullanıcının anahtarı)
    has_preauth: bool | None  # istekte; mesaj kesikse ve kanıt görülmediyse None


def _read_element(data: bytes, offset: int, end: int) -> tuple[int, int, int] | None:
    """DER öğesi: (etiket, içeriğin başı, içeriğin sonu). Son, veriyi aşabilir (kesik öğe)."""
    if offset + 2 > end:
        return None
    size, start = data[offset + 1], offset + 2
    if size >= 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4 or start + count > end:
            return None
        size = int.from_bytes(data[start : start + count])
        start += count
    return data[offset], start, start + size


def _open(data: bytes, span: Span | None, tag: int) -> Span | None:
    """Beklenen etiketli kapsayıcının içi; kesikse eldeki kadarı."""
    if span is None:
        return None
    element = _read_element(data, *span)
    if element is None or element[0] != tag:
        return None
    return element[1], min(element[2], span[1])


def _fields(data: bytes, span: Span | None) -> dict[int, Span]:
    """SEQUENCE içindeki numaralı alanlar; kesik son alan eldeki kadarıyla verilir."""
    fields: dict[int, Span] = {}
    inner = _open(data, span, _SEQUENCE)
    if inner is None:
        return fields
    offset, end = inner
    for _ in range(_MAX_FIELDS):
        element = _read_element(data, offset, end)
        if element is None:
            break
        fields.setdefault(element[0] - _CONTEXT, (element[1], min(element[2], end)))
        offset = element[2]
    return fields


def _primitive(data: bytes, span: Span | None, tag: int, limit: int) -> bytes | None:
    """Tam ve sınırdan kısa bir basit değer; kesik değer yanlış okunmasın diye None."""
    element = _read_element(data, *span) if span else None
    if element is None or element[0] != tag or element[2] > span[1] or not 0 < element[2] - element[1] <= limit:
        return None
    return data[element[1] : element[2]]


def _integer(data: bytes, span: Span | None) -> int | None:
    raw = _primitive(data, span, _INTEGER, 5)
    return None if raw is None else int.from_bytes(raw, signed=True)


def _text(data: bytes, span: Span | None) -> str:
    return escape_text(_primitive(data, span, _GENERAL_STRING, _MAX_NAME_BYTES) or b"")


def _principal(data: bytes, span: Span | None) -> str:
    """`servis/makine` biçiminde ad; bir parçası okunamıyorsa boş (yarım ad başka bir addır)."""
    inner = _open(data, _fields(data, span).get(1), _SEQUENCE)
    if inner is None:
        return ""
    offset, end = inner
    parts: list[str] = []
    while offset < end:
        element = _read_element(data, offset, end)
        part = _text(data, (offset, end))
        if element is None or not part or len(parts) >= _MAX_NAME_PARTS:
            return ""
        parts.append(part)
        offset = element[2]
    return "/".join(parts)


def _etypes(data: bytes, span: Span | None) -> tuple[int, ...]:
    inner = _open(data, span, _SEQUENCE)
    if inner is None:
        return ()
    offset, end = inner
    values: list[int] = []
    while len(values) < _MAX_ETYPES:
        value = _integer(data, (offset, end))
        if value is None:
            break
        values.append(value)
        offset = _read_element(data, offset, end)[2]
    return tuple(values)


def _has_preauth(data: bytes, span: Span | None, is_complete: bool) -> bool | None:
    """Ön kimlik alanında kimlik kanıtı var mı?

    Kesik mesajda "yok" denemez: kanıt sonraki parçada olabilir ve olağan bir oturum
    açma, ön kimliksiz istek sanılırdı.
    """
    inner = _open(data, span, _SEQUENCE)
    if inner is not None:
        offset, end = inner
        for _ in range(_MAX_PADATA):
            if offset >= end:
                break
            element = _read_element(data, offset, end)
            if element is None:
                return None
            if _integer(data, _fields(data, (offset, end)).get(1)) in _PROOF_PADATA:
                return True
            offset = element[2]
        else:
            return None
    return False if is_complete else None


def read_kerberos(message: bytes) -> KerberosMessage | None:
    """KDC mesajını okur; TCP uzunluk öneki varsa atlar, başka her şeyde None."""
    if len(message) < _MIN_LENGTH:
        return None
    # Bazı istemciler uzunluk önekini ayrı bir parçada gönderir; o zaman mesaj baştan başlar.
    start = 0 if message[0] in _MESSAGES else _LENGTH_PREFIX
    known = _MESSAGES.get(message[start])
    outer = _read_element(message, start, len(message))
    if known is None or outer is None:
        return None
    name, number, version_field, type_field = known
    is_complete = outer[2] <= len(message)
    fields = _fields(message, (outer[1], min(outer[2], len(message))))
    if _integer(message, fields.get(version_field)) != _VERSION or _integer(message, fields.get(type_field)) != number:
        return None

    client = service = realm = None
    error_code = ticket_etype = reply_etype = has_preauth = None
    requested: tuple[int, ...] = ()
    if name.endswith("REQ"):
        body = _fields(message, fields.get(4))
        client, realm, service = body.get(1), body.get(2), body.get(3)
        requested = _etypes(message, body.get(8))
        has_preauth = _has_preauth(message, fields.get(3), is_complete)
    elif name.endswith("REP"):
        ticket = _fields(message, _open(message, fields.get(5), _TICKET))
        client, realm, service = fields.get(4), ticket.get(1), ticket.get(2)
        ticket_etype = _integer(message, _fields(message, ticket.get(3)).get(0))
        reply_etype = _integer(message, _fields(message, fields.get(6)).get(0))
    else:
        error_code = _integer(message, fields.get(6))
        client, realm, service = fields.get(8), fields.get(9), fields.get(10)
    return KerberosMessage(
        message_type=name, error_code=error_code, client_name=_principal(message, client),
        service_name=_principal(message, service), realm=_text(message, realm), requested_etypes=requested,
        ticket_etype=ticket_etype, reply_etype=reply_etype, has_preauth=has_preauth,
    )


def starts_kerberos(payload: bytes) -> bool:
    """TCP yükü bir KDC mesajının başı olabilir mi? Uzunluk öneki ayrı parçada gelebilir."""
    if payload[0] in _MESSAGES:
        return True
    return payload[0] == 0 and (len(payload) <= _LENGTH_PREFIX or payload[_LENGTH_PREFIX] in _MESSAGES)


def measure_kerberos(payload: bytes) -> tuple[int, int | None]:
    """(mesajın eksik baytı, toplam uzunluğu)."""
    if payload[0] in _MESSAGES:
        element = _read_element(payload, 0, len(payload))
        return (1, None) if element is None else (element[2] - len(payload), element[2])
    if len(payload) < _LENGTH_PREFIX:
        return _LENGTH_PREFIX - len(payload), None
    end = _LENGTH_PREFIX + int.from_bytes(payload[:_LENGTH_PREFIX])
    return end - len(payload), end
