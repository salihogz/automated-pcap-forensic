# modules/app_layer/tls.py
"""
Automated PCAP Forensic Analysis Tool - TLS el sıkışması ve sertifika okuma.

Şifreli bağlantıda açıkta kalan üç mesajı okur: ClientHello (gidilen ad),
ServerHello (seçilen sürüm) ve TLS 1.2'ye kadar sunucu sertifikası. Hello mesajları
hem TCP yükünden (kayıt başlığıyla) hem `HandshakeAssembler` çıktısından okunur.
Yarım mesaj None döner: eksik okunan bir ClientHello "SNI yok" gibi görünürdü.

KAPSAM DIŞI: imza ve zincir doğrulama. `self_signed` yalnız konu ile yayıncının aynı
olduğunu söyler. Girdi saldırganın denetimindedir; hiçbir bayt istisna fırlatmaz.
"""
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from modules.app_layer.http import decode_text
from modules.app_layer.ja4 import build_ja4, is_grease

CLIENT_HELLO = 1
SERVER_HELLO = 2
CERTIFICATE = 11
HANDSHAKE_RECORD = 22

RECORD_HEADER = 5
MESSAGE_HEADER = 4
# Birleştirici yön başına 16 KB verir; daha uzunu okumak yalnız saldırganın işine yarar.
MAX_HANDSHAKE = 16_384
_RANDOM_LENGTH = 32
_MAX_NAME = 255
_SERVER_NAME = 0
_SIGNATURE_ALGORITHMS = 13
_ALPN = 16
_SUPPORTED_VERSIONS = 43

# Adlar alfabetik sıralandığında sürüm sırasını verir; kural doğrudan karşılaştırabilir.
_VERSION_NAMES = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
TLS13 = _VERSION_NAMES[0x0304]
# Taslak TLS 1.3 sürümleri (0x7f00 + taslak no) ve Facebook'un taslağı.
_DRAFT_TLS13_MAJORS = frozenset({0x7F, 0xFB})

_COMMON_NAME = b"\x55\x04\x03"
_SEQUENCE = 0x30
_SET = 0x31
_OID = 0x06
_VERSION_TAG = 0xA0
_STRING_ENCODINGS = {
    0x0C: "utf-8", 0x12: "ascii", 0x13: "ascii", 0x14: "latin-1", 0x16: "ascii", 0x1A: "ascii",
    0x1C: "utf-32-be", 0x1E: "utf-16-be",
}
_TIME_FORMATS = {
    0x17: re.compile(rb"(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:Z|([+-])(\d{2})(\d{2}))"),
    0x18: re.compile(rb"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d{1,9})?(?:Z|([+-])(\d{2})(\d{2}))"),
}


@dataclass(frozen=True, slots=True)
class ClientHello:
    """İstemcinin istediği ad, önerdiği en yüksek sürüm ve programının parmak izi."""
    sni: str | None
    version: str
    offers_tls13: bool
    ja4: str | None = None


@dataclass(frozen=True, slots=True)
class ServerHello:
    """Sunucunun seçtiği sürüm."""
    negotiated_version: str


@dataclass(frozen=True, slots=True)
class CertificateInfo:
    """Yaprak sertifikanın kimliği. Tarihler epoch saniyesidir; okunamayan alan None'dır."""
    subject_cn: str | None
    issuer_cn: str | None
    self_signed: bool
    not_before: int | None
    not_after: int | None


def _uint(data: bytes, start: int, size: int) -> int:
    return int.from_bytes(data[start:start + size])


def _codes(data: bytes) -> list[int]:
    """Ardışık iki baytlık değerler; artan tek bayt atılır."""
    return [_uint(data, index, 2) for index in range(0, len(data) - 1, 2)]


def _version_name(code: int) -> str | None:
    if code >> 8 in _DRAFT_TLS13_MAJORS:
        return TLS13
    return _VERSION_NAMES.get(code)


def _unwrap_records(data: bytes) -> bytes:
    """TLS kayıt başlıklarını çıkarır; el sıkışma dışındaki ilk kayıtta durur."""
    handshake = bytearray()
    position = 0
    while (
        len(handshake) < MAX_HANDSHAKE
        and position + RECORD_HEADER <= len(data)
        and data[position] == HANDSHAKE_RECORD
        and data[position + 1] == 3
    ):
        body = position + RECORD_HEADER
        length = _uint(data, position + 3, 2)
        handshake += data[body:body + length]
        position = body + length
    return bytes(handshake)


def _hello_body(payload: bytes, message_type: int) -> bytes | None:
    """İlk mesaj istenen tipte ve eksiksizse gövdesi."""
    if not payload or payload[0] not in (HANDSHAKE_RECORD, message_type):
        return None
    if payload[0] == HANDSHAKE_RECORD:
        # Kayıtları açmadan önce mesaj tipine bak: şifreli Finished de 0x16 ile başlar.
        if len(payload) <= RECORD_HEADER or payload[RECORD_HEADER] != message_type:
            return None
        payload = _unwrap_records(payload)
    end = MESSAGE_HEADER + _uint(payload, 1, 3)
    if len(payload) < MESSAGE_HEADER or not MESSAGE_HEADER < end <= min(len(payload), MAX_HANDSHAKE):
        return None
    return payload[MESSAGE_HEADER:end]


def _extensions(body: bytes, position: int) -> Iterator[tuple[int, bytes]]:
    """(tip, veri) çiftleri; sınırı aşan uzantıda durur."""
    end = min(len(body), position + 2 + _uint(body, position, 2))
    position += 2
    while position + 4 <= end:
        start = position + 4
        position = start + _uint(body, position + 2, 2)
        if position > end:
            return
        yield _uint(body, start - 4, 2), body[start:position]


def _read_server_name(data: bytes) -> str | None:
    length = _uint(data, 3, 2)
    if len(data) < 5 or data[2] != 0 or not length or 5 + length > len(data):
        return None
    return decode_text(data[5:5 + length], _MAX_NAME)


def read_client_hello(payload: bytes) -> ClientHello | None:
    """Yük tam bir ClientHello ile başlıyorsa SNI ve sürüm bilgisi, değilse None."""
    body = _hello_body(payload, CLIENT_HELLO)
    if body is None or len(body) < 2 + _RANDOM_LENGTH + 1:
        return None
    legacy = _version_name(_uint(body, 0, 2))
    position = 2 + _RANDOM_LENGTH
    position += 1 + body[position]                # oturum kimliği
    if legacy is None or position + 2 > len(body):
        return None
    ciphers_start = position + 2
    position += 2 + _uint(body, position, 2)
    ciphers = _codes(body[ciphers_start:position])
    if position >= len(body):
        return None
    position += 1 + body[position]                # sıkıştırma yöntemleri
    if position > len(body):
        return None

    sni = None
    versions = []
    version_code = _uint(body, 0, 2)
    kinds = []
    signatures: list[int] = []
    alpn = b""
    for kind, data in _extensions(body, position):
        kinds.append(kind)
        if kind == _SERVER_NAME and sni is None:
            sni = _read_server_name(data)
        elif kind == _SIGNATURE_ALGORITHMS:
            signatures = _codes(data[2:2 + _uint(data, 0, 2)])
        elif kind == _ALPN and len(data) > 2:
            alpn = data[3:3 + data[2]]
        elif kind == _SUPPORTED_VERSIONS and data:
            # GREASE değerleri adsızdır ve burada elenir; yoksa "en yüksek sürüm" onlar olurdu.
            codes = _codes(data[1:1 + data[0]])
            versions += [name for code in codes if (name := _version_name(code))]
            version_code = max((code for code in codes if not is_grease(code)), default=version_code)
    version = max(versions, default=legacy)
    return ClientHello(
        sni=sni, version=version, offers_tls13=version == TLS13,
        ja4=build_ja4(version_code, ciphers, kinds, signatures, alpn),
    )


def read_server_hello(payload: bytes) -> ServerHello | None:
    """Yük tam bir ServerHello ile başlıyorsa seçilen sürüm, değilse None."""
    body = _hello_body(payload, SERVER_HELLO)
    if body is None or len(body) < 2 + _RANDOM_LENGTH + 1:
        return None
    version = _version_name(_uint(body, 0, 2))
    position = 2 + _RANDOM_LENGTH
    position += 1 + body[position] + 2 + 1        # oturum kimliği, şifre takımı, sıkıştırma
    if version is None or position > len(body):
        return None
    for kind, data in _extensions(body, position):
        # TLS 1.3 sunucusu eski alana 1.2 yazar; gerçek sürüm yalnız bu uzantıdadır.
        if kind == _SUPPORTED_VERSIONS and len(data) == 2:
            version = _version_name(_uint(data, 0, 2)) or version
    return ServerHello(negotiated_version=version)


def _read_tlv(data: bytes, position: int, end: int) -> tuple[int, int, int] | None:
    """DER öğesi: (etiket, içerik başı, içerik sonu). Belirsiz uzunluk DER'de yasaktır."""
    if position + 2 > end or data[position] & 0x1F == 0x1F:
        return None
    length = data[position + 1]
    start = position + 2
    if length & 0x80:
        size = length & 0x7F
        if not 1 <= size <= 4 or start + size > end:
            return None
        length = _uint(data, start, size)
        start += size
    return (data[position], start, start + length) if start + length <= end else None


def _children(data: bytes, start: int, end: int) -> Iterator[tuple[int, int, int]]:
    """Bir yapının doğrudan alt öğeleri; her adım en az iki bayt ilerler, bozuk öğede durur."""
    while (item := _read_tlv(data, start, end)) is not None:
        yield item
        start = item[2]


def _read_common_name(data: bytes, start: int, end: int) -> str | None:
    """Addaki son CN; birden çoksa en özel olan sondadır."""
    name = None
    for set_tag, set_start, set_end in _children(data, start, end):
        if set_tag != _SET:
            continue
        for _, pair_start, pair_end in _children(data, set_start, set_end):
            oid = _read_tlv(data, pair_start, pair_end)
            if oid is None or oid[0] != _OID or data[oid[1]:oid[2]] != _COMMON_NAME:
                continue
            value = _read_tlv(data, oid[2], pair_end)
            encoding = _STRING_ENCODINGS.get(value[0]) if value else None
            if encoding is None:
                continue
            raw = data[value[1]:value[2]]
            if encoding.startswith("utf-") and encoding != "utf-8":
                raw = raw.decode(encoding, "replace").encode("utf-8", "replace")
            elif encoding == "latin-1":
                raw = raw.decode(encoding).encode("utf-8")
            name = decode_text(raw, _MAX_NAME)
    return name


def _read_time(data: bytes, item: tuple[int, int, int]) -> int | None:
    pattern = _TIME_FORMATS.get(item[0])
    match = pattern.fullmatch(data[item[1]:item[2]]) if pattern else None
    if match is None:
        return None
    year, month, day, hour, minute = (int(match.group(index)) for index in range(1, 6))
    if item[0] == 0x17:
        year += 1900 if year >= 50 else 2000      # RFC 5280'in iki haneli yıl kuralı
    try:
        moment = datetime(year, month, day, hour, minute, int(match.group(6) or 0), tzinfo=UTC)
        if match.group(7):
            offset = timedelta(hours=int(match.group(8)), minutes=int(match.group(9)))
            moment += -offset if match.group(7) == b"+" else offset
        return int(moment.timestamp())
    except (ValueError, OverflowError):           # 13. ay, 9999 sonrası gibi uydurma tarihler
        return None


def _parse_certificate(der: bytes) -> CertificateInfo | None:
    certificate = _read_tlv(der, 0, len(der))
    if certificate is None or certificate[0] != _SEQUENCE:
        return None
    body = _read_tlv(der, certificate[1], certificate[2])
    if body is None or body[0] != _SEQUENCE:
        return None
    fields = []
    for item in _children(der, body[1], body[2]):
        # Sürüm alanı v1 sertifikada yoktur; atlanınca iki biçim aynı sıraya oturur.
        if item[0] == _VERSION_TAG and not fields:
            continue
        fields.append(item)
        if len(fields) == 5:
            break
    # seri no, imza algoritması, yayıncı, geçerlilik, konu
    if len(fields) < 5 or any(field[0] != _SEQUENCE for field in fields[1:]):
        return None
    _, _, issuer, validity, subject = fields
    times = [_read_time(der, item) for item in _children(der, validity[1], validity[2])][:2]
    if len(times) < 2:
        return None
    return CertificateInfo(
        subject_cn=_read_common_name(der, subject[1], subject[2]),
        issuer_cn=_read_common_name(der, issuer[1], issuer[2]),
        self_signed=der[subject[1]:subject[2]] == der[issuer[1]:issuer[2]],
        not_before=times[0],
        not_after=times[1],
    )


def read_certificate(data: bytes) -> CertificateInfo | None:
    """
    Sunucu akışındaki yaprak sertifika. `data` birleştirici çıktısı, kayıt başlıklı yük ya
    da tek başına DER olabilir. Zincirin kalanı eksikse sorun değil: yaprak ilk sıradadır.
    """
    if not data:
        return None
    if data[0] == _SEQUENCE:
        return _parse_certificate(data[:MAX_HANDSHAKE])
    if data[0] == HANDSHAKE_RECORD:
        data = _unwrap_records(data)
    elif data[0] not in (SERVER_HELLO, CERTIFICATE):
        return None
    position = 0
    limit = min(len(data), MAX_HANDSHAKE)
    while position + MESSAGE_HEADER <= limit:
        body = position + MESSAGE_HEADER
        if data[position] == CERTIFICATE:
            start = body + 6                      # zincir uzunluğu + yaprak uzunluğu
            end = start + _uint(data, body + 3, 3)
            return _parse_certificate(data[start:end])  # yaprak kesikse DER sınırı yakalar
        position = body + _uint(data, position + 1, 3)
    return None
