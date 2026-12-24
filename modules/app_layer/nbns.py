# modules/app_layer/nbns.py
"""
Automated PCAP Forensic Analysis Tool - NetBIOS ad sorgusu ve olumlu yanıtı (UDP 137).

Yalnız "bu ad kimde?" sorusu (NB) ve ona verilen adresli yanıt okunur. Ad kaydı,
yenileme ve düğüm durumu (NBSTAT) mesajları aynı porttadır ama kimse kimseye adres
bildirmez; sorgu sanılsalardı sahte yanıt arayan kural yanlış eşleşirdi.
"""
import struct
from dataclasses import dataclass
from socket import inet_ntoa

from modules.app_layer.dns_header import MAX_ADDRESSES, escape_text, read_labels, skip_name

_HEADER = struct.Struct("!HHHH")  # işlem no, bayraklar, soru, yanıt
_RECORD = struct.Struct("!HHIH")
_HEADER_LENGTH = 12
_ENCODED_LENGTH = 32  # 15 karakter ad + 1 bayt tür, her bayt iki harf
# Başlık + kodlanmış ad (34) + tip ve sınıf (4): en kısa sorgu.
_MIN_LENGTH = _HEADER_LENGTH + 34 + 4
_NB = 0x0020
_RESPONSE = 0x8000
_OPCODE_MASK = 0x7800
_RCODE_MASK = 0x000F
_ADDRESS_ENTRY = 6  # 2 bayt bayrak + IPv4


@dataclass(frozen=True, slots=True)
class NbnsMessage:
    """NetBIOS ad sorgusu ya da olumlu yanıtı; `name` tür baytı ve dolgu olmadan."""

    transaction_id: int
    is_response: bool
    name: str
    answer_ips: tuple[str, ...]


def _decode_name(label: bytes) -> str | None:
    """`FHFAEBEE...` kodlamasını çözer: her harf çifti bir baytın iki yarısıdır."""
    if len(label) != _ENCODED_LENGTH or min(label) < 0x41 or max(label) > 0x50:  # A..P
        return None
    raw = bytes((label[i] - 0x41) << 4 | (label[i + 1] - 0x41) for i in range(0, _ENCODED_LENGTH, 2))
    return escape_text(raw[:15].rstrip(b" \x00"))


def read_nbns(message: bytes) -> NbnsMessage | None:
    """NetBIOS ad sorgusunu ya da olumlu yanıtını okur; başka her şeyde None."""
    if len(message) < _MIN_LENGTH or message[_HEADER_LENGTH] != _ENCODED_LENGTH:
        return None
    transaction_id, flags, questions, answers = _HEADER.unpack_from(message)
    if flags & _OPCODE_MASK or questions > 1:
        return None
    is_response = flags >= _RESPONSE
    if (flags & _RCODE_MASK or not answers) if is_response else questions != 1:
        return None

    offset = _HEADER_LENGTH
    if is_response and questions:  # Windows ve Samba soruyu yinelemez, sahte yanıt aracı yineleyebilir
        offset = skip_name(message, offset)
        if offset < 0:
            return None
        offset += 4
    found = read_labels(message, offset)
    if found is None or not found[0]:
        return None
    labels, offset = found
    name = _decode_name(labels[0])
    if name is None or offset + 4 > len(message) or message[offset] << 8 | message[offset + 1] != _NB:
        return None
    if not is_response:
        return NbnsMessage(transaction_id, False, name, ())

    start = offset + _RECORD.size
    if start > len(message):
        return None
    length = _RECORD.unpack_from(message, offset)[3]
    count = min(length, len(message) - start) // _ADDRESS_ENTRY
    addresses = tuple(
        inet_ntoa(message[entry + 2 : entry + _ADDRESS_ENTRY])
        for entry in range(start, start + min(count, MAX_ADDRESSES) * _ADDRESS_ENTRY, _ADDRESS_ENTRY)
    )
    return NbnsMessage(transaction_id, True, name, addresses) if addresses else None
