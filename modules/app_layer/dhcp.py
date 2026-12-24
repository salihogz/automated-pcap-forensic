# modules/app_layer/dhcp.py
"""
Automated PCAP Forensic Analysis Tool - DHCPv4 mesajı (UDP 67/68).

Sahte DHCP sunucusunun kurbana verdiği ağ geçidi ve DNS adresini görünür kılar.
Seçeneklerin kalanı kesik ya da bozuksa o yere kadar okunan döner.
"""
from collections.abc import Iterator
from dataclasses import dataclass
from socket import inet_ntoa

from modules.app_layer.dns_header import MAX_ADDRESSES, escape_text

_COOKIE = b"\x63\x82\x53\x63"
_COOKIE_START, _OPTIONS_START = 236, 240
_SNAME = slice(44, 108)
_FILE = slice(108, 236)

_ROUTER, _DNS, _HOSTNAME, _REQUESTED, _OVERLOAD, _TYPE, _SERVER = 3, 6, 12, 50, 52, 53, 54
_WANTED = frozenset({_ROUTER, _DNS, _HOSTNAME, _REQUESTED, _OVERLOAD, _TYPE, _SERVER})
_PAD, _END = 0, 255
# Tek seçeneğin taşıyabileceği en uzun değer. Bölünmüş seçenek birleştirilirken de
# aşılmaz; yoksa binlerce parça her seferinde büyüyen bir değeri kopyalatırdı.
_MAX_VALUE = 255

_MESSAGE_TYPES = {
    1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE",
    5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM",
}


@dataclass(frozen=True, slots=True)
class DhcpMessage:
    """DHCPv4 mesajı; mesajda olmayan (ya da 0.0.0.0 olan) adres None'dır."""

    message_type: str
    transaction_id: int
    client_mac: str
    your_ip: str | None
    server_id: str | None
    requested_ip: str | None
    router: str | None  # birden çoksa ilki: istemci önce onu kullanır
    dns_servers: tuple[str, ...]
    hostname: str


def _iterate_options(data: bytes) -> Iterator[tuple[int, bytes]]:
    """(kod, değer) çiftleri; sonu gelmeyen seçenekte durur."""
    offset, total = 0, len(data)
    while offset < total:
        code = data[offset]
        offset += 1
        if code == _PAD:
            continue
        if code == _END or offset >= total:
            return
        end = offset + 1 + data[offset]
        if end > total:
            return
        yield code, data[offset + 1 : end]
        offset = end


def _collect(options: dict[int, bytes], data: bytes) -> None:
    """Gereken seçenekleri ekler; yinelenen kod RFC 3396 gereği aynı değerin devamıdır."""
    for code, value in _iterate_options(data):
        if code in _WANTED:
            options[code] = (options.get(code, b"") + value)[:_MAX_VALUE]


def _addresses(value: bytes) -> tuple[str, ...]:
    count = min(len(value) // 4, MAX_ADDRESSES)
    return tuple(inet_ntoa(value[i * 4 : i * 4 + 4]) for i in range(count))


def _first_address(value: bytes) -> str | None:
    address = value[:4]
    return inet_ntoa(address) if len(address) == 4 and any(address) else None


def read_dhcp(message: bytes) -> DhcpMessage | None:
    """DHCPv4 mesajını okur; eski BOOTP ve bilinmeyen mesaj tipinde None."""
    if (
        len(message) <= _OPTIONS_START
        or message[0] not in (1, 2)
        or message[1:3] != b"\x01\x06"  # Ethernet, 6 baytlık adres
        or message[_COOKIE_START:_OPTIONS_START] != _COOKIE
    ):
        return None
    options: dict[int, bytes] = {}
    _collect(options, message[_OPTIONS_START:])
    # Seçenekler `file` ve `sname` alanlarına taşabilir. Okunmazsa sahte sunucu ağ
    # geçidini oraya yazıp görünmez olurdu; istemciler ikisini de okur.
    overload = options.get(_OVERLOAD, b"")[:1]
    if overload in (b"\x01", b"\x03"):
        _collect(options, message[_FILE])
    if overload in (b"\x02", b"\x03"):
        _collect(options, message[_SNAME])

    message_type = _MESSAGE_TYPES.get(int.from_bytes(options.get(_TYPE, b"")[:1]))
    if message_type is None:
        return None
    return DhcpMessage(
        message_type=message_type,
        transaction_id=int.from_bytes(message[4:8]),
        client_mac=message[28:34].hex(":"),
        your_ip=_first_address(message[16:20]),
        server_id=_first_address(options.get(_SERVER, b"")),
        requested_ip=_first_address(options.get(_REQUESTED, b"")),
        router=_first_address(options.get(_ROUTER, b"")),
        dns_servers=_addresses(options.get(_DNS, b"")),
        hostname=escape_text(options.get(_HOSTNAME, b"").rstrip(b"\x00")),
    )
