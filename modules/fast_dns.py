# modules/fast_dns.py
"""
Automated PCAP Forensic Analysis Tool - Hızlı DNS okuma.

DNS ağırlıklı bir capture'da (ör. DNS sunucusunun önünde alınmış bir kayıt) her
paket Scapy'ye gidiyordu ve 60 bin paket 13 sn sürüyordu; raporda kullanılan ise
yalnızca soru, yön ve A/AAAA yanıtlarıdır.

`fast_headers` ile AYNI değişmez kural geçerlidir: `read_dns` ya Scapy yoluyla
birebir aynı sonucu verir ya da None döndürüp paketi Scapy'ye bırakır. Bu yüzden
mesaj son baytına kadar doğrulanır; kullanılmayan bir kayıt bile bozuksa Scapy
DNS katmanının tamamını düşürebilir ve sonuç değişir.
"""
import struct
from socket import AF_INET, AF_INET6, inet_ntop
from typing import NamedTuple

from scapy.layers.dns import DNSRR_DISPATCHER

import config

_HEADER = struct.Struct("!HHHHHH")
_RECORD = struct.Struct("!HHIH")  # tip, sınıf, TTL, veri uzunluğu
_HEADER_LENGTH = 12
_MAX_NAME_LENGTH = 255
_MAX_JUMPS = 10
# Scapy liste başına 100 kayıttan sonrasını reddeder; sınıra yaklaşan mesaj ona kalır.
_MAX_RECORDS = 60

_A, _SOA, _MX, _TXT, _AAAA, _SRV, _OPT = 1, 6, 15, 16, 28, 33, 41
_NAME_TYPES = frozenset({2, 3, 4, 5, 12, 39})  # NS, MD, MF, CNAME, PTR, DNAME
# Scapy'nin alan alan çözdüğü, burada doğrulanmayan tipler (DNSSEC, HTTPS ...).
# Tablo Scapy'den okunur: yeni sürüm yeni bir tip çözerse o da ona bırakılır.
# Geri kalan her tip (KEY, NULL, özel tipler) Scapy'de de ham bayttır.
_STRUCTURED_TYPES = frozenset(DNSRR_DISPATCHER) - {_SOA, _MX, _SRV, _OPT}
_ADDRESS_FAMILIES = {_A: (AF_INET, 4), _AAAA: (AF_INET6, 16)}
_SOA_NUMBERS = 20
_MIN_MESSAGE = 17  # başlık, kök ad, tip ve sınıf
# DNS'in kendi yolu (53) ve aynı biçimi kullanan, ayrı okuyucusu olan protokoller.
_OTHER_NAME_PORTS = frozenset({53, 137, 138, 5353, 5355})


class DnsFields(NamedTuple):
    """`PacketInfo`nun DNS alanları."""

    query_name: str
    query_type: str
    is_response: bool
    answers: tuple[tuple[str, str], ...]
    rcode: int
    transaction_id: int


class _UnusualError(Exception):
    """Mesaj sıradan değil; Scapy çözmeli."""


def _read_name(message: bytes, offset: int) -> tuple[bytes, int]:
    """Alan adını çözer; (noktalı ad, adın mesajda bittiği konum) döndürür."""
    labels: list[bytes] = []
    end = -1
    jumps = length = 0
    while True:
        size = message[offset]
        offset += 1
        if size == 0:
            break
        if size >= 0xC0:
            target = (size & 0x3F) << 8 | message[offset]
            if end < 0:
                end = offset + 1
            jumps += 1
            # Yalnız geriye işaret eden gösterici: döngü ve başlığa işaret imkânsız.
            if jumps > _MAX_JUMPS or not _HEADER_LENGTH <= target < offset - 1:
                raise _UnusualError
            offset = target
            continue
        length += size + 1
        if size > 63 or length > _MAX_NAME_LENGTH or offset + size >= len(message):
            raise _UnusualError
        labels.append(message[offset : offset + size])
        offset += size
    return b".".join(labels), offset if end < 0 else end


def _check_data(message: bytes, record_type: int, start: int, end: int) -> None:
    """Kaydın verisi tipine uygun ve eksiksiz mi? Değilse `_UnusualError` fırlatır."""
    if record_type in _ADDRESS_FAMILIES:
        valid = end - start == _ADDRESS_FAMILIES[record_type][1]
    elif record_type in _NAME_TYPES:
        valid = _read_name(message, start)[1] == end
    elif record_type == _MX:
        valid = _read_name(message, start + 2)[1] == end
    elif record_type == _SRV:
        valid = _read_name(message, start + 6)[1] == end
    elif record_type == _SOA:
        middle = _read_name(message, start)[1]
        valid = _read_name(message, middle)[1] + _SOA_NUMBERS == end
    elif record_type == _TXT:
        while start < end:
            start += message[start] + 1
        valid = start == end
    elif record_type == _OPT:
        valid = start == end  # EDNS seçenekleri ayrıca çözülür; seçeneksizi zararsızdır
    else:
        valid = record_type not in _STRUCTURED_TYPES
    if not valid:
        raise _UnusualError


def read_record(message: bytes, offset: int, *, is_question: bool) -> tuple[int, str | None, int] | None:
    """Tek kaydın (tipi, A/AAAA adresi, bittiği yer); kayıt sıradan değilse None (Scapy çözmeli).

    Mesajın ilk sorusu da None'dur: rapor onun adını Scapy'nin çözdüğü nesneden okur.
    """
    if is_question and offset == _HEADER_LENGTH:
        return None
    try:
        _name, offset = _read_name(message, offset)
        if is_question:
            end = offset + 4
            return (message[offset] << 8 | message[offset + 1], None, end) if end <= len(message) else None
        record_type, _class, _ttl, length = _RECORD.unpack_from(message, offset)
        start = offset + _RECORD.size
        end = start + length
        if end > len(message):
            return None
        _check_data(message, record_type, start, end)
        family = _ADDRESS_FAMILIES.get(record_type)
        return record_type, inet_ntop(family[0], message[start:end]) if family else None, end
    except (_UnusualError, IndexError, struct.error, ValueError):
        return None


def read_moved_dns(src_port: int, dst_port: int, payload: bytes) -> DnsFields | None:
    """53 dışındaki bir UDP portunda DNS sorusu ya da yanıtı; değilse None.

    Tünel, sunucusunu 5300 portuna taşıyarak bütün DNS kurallarından kaçıyordu. Port kanıt
    olmadığından mesajın son baytına kadar sağlam olması aranır; ilk karşılaştırmalar (tek soru,
    sıradan sorgu türü) ilgisiz yükün hemen hepsini eler.
    """
    if len(payload) < _MIN_MESSAGE or payload[4:6] != b"\0\1" or payload[2] & 0x78 or payload[3] & 0x40:
        return None
    if src_port in _OTHER_NAME_PORTS or dst_port in _OTHER_NAME_PORTS:
        return None
    return read_dns(payload)


def read_dns(message: bytes) -> DnsFields | None:
    """DNS mesajını okur (TCP'deki uzunluk öneki çıkarılmış olmalı); sıradan değilse None (Scapy çözmeli)."""
    try:
        transaction_id, flags, questions, *counts = _HEADER.unpack_from(message)
        if questions != 1 or sum(counts) > _MAX_RECORDS:
            return None
        raw_name, offset = _read_name(message, _HEADER_LENGTH)
        query_name = raw_name.decode("utf-8", errors="backslashreplace").rstrip(".")
        if not query_name:
            return None
        type_number = message[offset] << 8 | message[offset + 1]
        offset += 4

        is_response = bool(flags & 0x8000)
        answers: list[tuple[str, str]] = []
        for index in range(sum(counts)):
            _name, offset = _read_name(message, offset)
            record_type, _class, _ttl, length = _RECORD.unpack_from(message, offset)
            start = offset + _RECORD.size
            offset = start + length
            _check_data(message, record_type, start, offset)
            if is_response and index < counts[0] and record_type in _ADDRESS_FAMILIES:
                address = inet_ntop(_ADDRESS_FAMILIES[record_type][0], message[start:offset])
                answers.append((address, query_name))
    except (_UnusualError, IndexError, struct.error, ValueError):
        return None
    if offset != len(message):
        return None
    return DnsFields(
        query_name,
        config.DNS_QTYPE_MAP.get(type_number, str(type_number)),
        is_response,
        tuple(answers),
        flags & 0x000F,
        transaction_id,
    )
