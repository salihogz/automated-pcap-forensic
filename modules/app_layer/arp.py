# modules/app_layer/arp.py
"""
Automated PCAP Forensic Analysis Tool - ARP isteği ve yanıtı.

Yalnız Ethernet üzerinde IPv4 için olan ARP okunur; adres zehirleme bunun dışında
bir donanım ya da protokol tipiyle yapılamaz.
"""
from dataclasses import dataclass
from socket import inet_ntoa

_LENGTH = 28
# Donanım 1 (Ethernet), protokol 0x0800 (IPv4), adres uzunlukları 6 ve 4, işlemin üst baytı.
_PREFIX = b"\x00\x01\x08\x00\x06\x04\x00"
_REQUEST, _REPLY = 1, 2
_NO_IP = b"\x00\x00\x00\x00"


@dataclass(frozen=True, slots=True)
class ArpMessage:
    """ARP isteği ya da yanıtı; MAC'ler küçük harf ve iki nokta ile."""

    is_reply: bool
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str
    is_gratuitous: bool  # kimse sormadan kendi adresini duyuruyor


def read_arp(packet: bytes) -> ArpMessage | None:
    """Ethernet başlığından sonraki ARP verisini okur; istek ya da yanıt değilse None."""
    if len(packet) < _LENGTH or not packet.startswith(_PREFIX):
        return None
    operation = packet[7]
    if operation not in (_REQUEST, _REPLY):
        return None
    sender_ip, target_ip = packet[14:18], packet[24:28]
    return ArpMessage(
        is_reply=operation == _REPLY,
        sender_mac=packet[8:14].hex(":"),
        sender_ip=inet_ntoa(sender_ip),
        target_mac=packet[18:24].hex(":"),
        target_ip=inet_ntoa(target_ip),
        # 0.0.0.0 henüz adresi olmayan makinenin yoklamasıdır, duyuru değildir.
        is_gratuitous=sender_ip == target_ip != _NO_IP,
    )
