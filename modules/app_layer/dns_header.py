# modules/app_layer/dns_header.py
"""
Automated PCAP Forensic Analysis Tool - DNS başlığı, soru ve yanıt adresleri.

`fast_dns` Scapy ile birebir aynı sonucu vermek zorunda olduğu için bozuk mesajı
reddeder. Buradaki amaç kanıt: yanıt kodu, işlem numarası ve TTL okunur; mesajın
sonu bozuk ya da kesikse o yere kadar okunan döner. Aksi halde saldırgan sona
birkaç bozuk bayt ekleyerek yanıtını kurallardan gizleyebilirdi.

LLMNR (UDP 5355) ve mDNS (UDP 5353) aynı mesaj biçimini kullanır.
"""
import struct
from dataclasses import dataclass
from socket import AF_INET, AF_INET6, inet_ntop

_HEADER = struct.Struct("!HHHHHH")
_RECORD = struct.Struct("!HHIH")  # tip, sınıf, TTL, veri uzunluğu
_HEADER_LENGTH = 12
_QUESTION_TAIL = 4  # tip ve sınıf
# Kök ad (1 bayt) dahil en kısa soru ve kayıt. Sayaçlar mesaja sığmıyorsa yük DNS
# değildir; ilgisiz trafiğin hemen hepsi bu tek karşılaştırmada elenir.
_MIN_QUESTION = 1 + _QUESTION_TAIL
_MIN_RECORD = 1 + _RECORD.size

_MAX_NAME_LENGTH = 255  # RFC 1035; kendine işaret eden adı da bu durdurur
_MAX_JUMPS = 10  # gerçek adlarda 1-2; etiket eklemeden zıplayan zinciri sınırlar
MAX_ADDRESSES = 16  # kanıta yeter; tek mesajla binlerce adres taşınmasın

_INTERNET = 1
_CLASS_MASK = 0x7FFF  # mDNS en üst biti "önbelleği temizle" anlamında kullanır
_ADDRESS_FAMILIES = {1: (AF_INET, 4), 28: (AF_INET6, 16)}  # A, AAAA


@dataclass(frozen=True, slots=True)
class DnsHeader:
    """DNS, LLMNR ya da mDNS mesajının kurallara gereken alanları.

    `question_name` gönderildiği harflerle durur: büyük/küçük harf karışımı da
    kanıttır, karşılaştıracak olan kendisi küçültür. mDNS yanıtında soru bölümü
    olmadığından ad boş, tip 0 kalır; yanıtın hangi ada verildiği `answer_name`dedir.
    """

    transaction_id: int
    is_response: bool
    rcode: int
    question_name: str
    question_type: int
    answer_name: str  # `answer_ips` içindeki ilk adresin kaydının adı
    answer_ips: tuple[str, ...]
    min_ttl: int | None  # yanıt bölümündeki bütün kayıtların en küçüğü


def _escape_char(char: str) -> str:
    """`\\x1b`, `\\u202e` biçimi; `unicode_escape` satır sonunu `\\n` yazardı, biçim tek kalsın."""
    code = ord(char)
    return f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def escape_text(raw: bytes) -> str:
    """Ağdan gelen metni rapora güvenle yazılacak hale getirir; uzunluğu çağıran sınırlar.

    Ters bölü de kaçışlanır; yoksa düz metin olarak gönderilen `\\x1b`, gerçek
    denetim karakterinden ayırt edilemezdi. `isprintable` yazı yönünü değiştiren ve
    sıfır genişlikli karakterleri de eler; bunlar adı raporda başka gösterir.
    """
    if b"\\" in raw:
        raw = raw.replace(b"\\", b"\\x5c")
    text = raw.decode("utf-8", errors="backslashreplace")
    if text.isprintable():
        return text
    return "".join(char if char.isprintable() else _escape_char(char) for char in text)


def read_labels(message: bytes, offset: int) -> tuple[list[bytes], int] | None:
    """Adın etiketlerini ve mesajda bittiği konumu döndürür; ad bozuk ya da kesikse None."""
    labels: list[bytes] = []
    total = len(message)
    end = -1
    jumps = length = 0
    while offset < total:
        size = message[offset]
        offset += 1
        if size == 0:
            return labels, offset if end < 0 else end
        if size >= 0xC0:
            if offset >= total:
                return None
            target = (size & 0x3F) << 8 | message[offset]
            if end < 0:
                end = offset + 1
            jumps += 1
            if jumps > _MAX_JUMPS or not _HEADER_LENGTH <= target < offset - 1:
                return None
            offset = target
            continue
        length += size + 1
        if size > 63 or length >= _MAX_NAME_LENGTH:
            return None
        labels.append(message[offset : offset + size])
        offset += size
    return None  # kesik etiket de buraya düşer: konum mesajın sonunu geçmiştir


def skip_name(message: bytes, offset: int) -> int:
    """Adın bittiği konum; bozuksa -1.

    Göstericiyi izlemez: her kayıtta izlemek, binlerce kaydı aynı uzun ada işaret
    eden tek bir mesajla analizi yavaşlatmaya izin verirdi.
    """
    total = len(message)
    while offset < total:
        size = message[offset]
        if size == 0:
            return offset + 1
        if size >= 0xC0:
            return offset + 2
        if size > 63:
            return -1
        offset += size + 1
    return -1


def _join_labels(labels: list[bytes]) -> str:
    """Noktalı ad. Etiketin içindeki nokta kaçışlanır; yoksa tek etiketlik
    `banka.com` gerçek alan adıyla aynı görünürdü."""
    raw = b".".join(labels)
    if raw.count(b".") == len(labels) - 1 or not labels:
        return escape_text(raw)
    return ".".join(escape_text(label).replace(".", "\\x2e") for label in labels)


def _read_answers(message: bytes, offset: int, count: int) -> tuple[str, tuple[str, ...], int | None]:
    """Yanıt bölümü: (ilk adresin adı, adresler, en küçük TTL). İlk bozuk kayıtta durur."""
    name = ""
    addresses: list[str] = []
    min_ttl: int | None = None
    total = len(message)
    for _ in range(count):
        owner = offset
        offset = skip_name(message, offset)
        if offset < 0 or offset + _RECORD.size > total:
            break
        record_type, record_class, ttl, length = _RECORD.unpack_from(message, offset)
        start = offset + _RECORD.size
        offset = start + length
        if offset > total:
            break
        if min_ttl is None or ttl < min_ttl:
            min_ttl = ttl
        family = _ADDRESS_FAMILIES.get(record_type)
        if (
            family
            and length == family[1]
            and record_class & _CLASS_MASK == _INTERNET
            and len(addresses) < MAX_ADDRESSES
        ):
            if not addresses:
                found = read_labels(message, owner)
                name = _join_labels(found[0]) if found else ""
            addresses.append(inet_ntop(family[0], message[start:offset]))
    return name, tuple(addresses), min_ttl


def read_dns_header(message: bytes) -> DnsHeader | None:
    """DNS/LLMNR/mDNS mesajını okur (TCP'deki uzunluk öneki çıkarılmış olmalı); değilse None."""
    total = len(message)
    if total < _HEADER_LENGTH:
        return None
    transaction_id, flags, questions, answers, authorities, extras = _HEADER.unpack_from(message)
    records = answers + authorities + extras
    if total < _HEADER_LENGTH + questions * _MIN_QUESTION + records * _MIN_RECORD:
        return None
    is_response = flags >= 0x8000
    question_name = ""
    question_type = 0
    offset = _HEADER_LENGTH
    if questions:
        found = read_labels(message, offset)
        if found is None or found[1] + _QUESTION_TAIL > total:
            return None
        labels, offset = found
        question_name = _join_labels(labels)
        question_type = message[offset] << 8 | message[offset + 1]
        offset += _QUESTION_TAIL
    elif not is_response or not (records or total == _HEADER_LENGTH):
        # Sorusuz mesaj yalnız mDNS yanıtında ve tek başlıktan oluşan hata yanıtında
        # olur; sıfırla dolu yükler de buraya düşer.
        return None

    answer_name, answer_ips, min_ttl = "", (), None
    # Sorgudaki yanıt bölümü mDNS'in "bunları zaten biliyorum" listesidir, yanıt değildir.
    if is_response and answers:
        for _ in range(questions - 1):
            offset = skip_name(message, offset)
            if offset < 0:
                break
            offset += _QUESTION_TAIL
        if offset > 0:
            answer_name, answer_ips, min_ttl = _read_answers(message, offset, answers)
    return DnsHeader(
        transaction_id, is_response, flags & 0x000F, question_name, question_type,
        answer_name, answer_ips, min_ttl,
    )
