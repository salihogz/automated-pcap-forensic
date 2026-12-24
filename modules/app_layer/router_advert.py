# modules/app_layer/router_advert.py
"""
Automated PCAP Forensic Analysis Tool - IPv6 yönlendirici duyurusu (ICMPv6 tip 134).

Sahte duyuru, IPv6 kullanmayan ağda bile makinelerin trafiğini ve DNS'ini üstüne
çeker. Kalanı kesik ya da bozuk duyuruda o yere kadar okunan döner.
"""
from dataclasses import dataclass
from socket import AF_INET6, inet_ntop

from modules.app_layer.dns_header import MAX_ADDRESSES

_TYPE = 134
_OPTIONS_START = 16
_UNIT = 8  # seçenek uzunluğu 8 baytlık birimle yazılır
_SOURCE_MAC, _PREFIX, _DNS = 1, 3, 25
_PREFIX_LENGTH = 32
_DNS_START = 8
_ADDRESS = 16


@dataclass(frozen=True, slots=True)
class RouterAdvert:
    """Yönlendirici duyurusu; `router_lifetime` 0 ise gönderen varsayılan ağ geçidi değildir."""

    router_lifetime: int
    prefixes: tuple[str, ...]  # "2001:db8::/64"
    dns_servers: tuple[str, ...]
    source_mac: str | None


def read_router_advert(icmpv6: bytes) -> RouterAdvert | None:
    """ICMPv6 başlığından başlayan veriyi okur; yönlendirici duyurusu değilse None."""
    total = len(icmpv6)
    if total < _OPTIONS_START or icmpv6[0] != _TYPE or icmpv6[1] != 0:
        return None
    # Seller tek duyuruya yüzlerce önek koyar; ilk MAX_ADDRESSES tanesi kanıta yeter.
    prefixes: list[str] = []
    dns_servers: list[str] = []
    source_mac: str | None = None
    offset = _OPTIONS_START
    while offset + _UNIT <= total:
        kind = icmpv6[offset]
        length = icmpv6[offset + 1] * _UNIT
        end = offset + length
        if length == 0 or end > total:  # sıfır uzunluk ilerlemez, döngü bitmezdi
            break
        if kind == _SOURCE_MAC and source_mac is None:
            source_mac = icmpv6[offset + 2 : offset + 8].hex(":")
        elif kind == _PREFIX and length == _PREFIX_LENGTH and len(prefixes) < MAX_ADDRESSES:
            bits = icmpv6[offset + 2]
            if bits <= 128:
                prefixes.append(f"{inet_ntop(AF_INET6, icmpv6[offset + 16 : end])}/{bits}")
        elif kind == _DNS:
            for start in range(offset + _DNS_START, end - _ADDRESS + 1, _ADDRESS):
                if len(dns_servers) >= MAX_ADDRESSES:
                    break
                dns_servers.append(inet_ntop(AF_INET6, icmpv6[start : start + _ADDRESS]))
        offset = end
    return RouterAdvert(
        router_lifetime=icmpv6[6] << 8 | icmpv6[7],
        prefixes=tuple(prefixes),
        dns_servers=tuple(dns_servers),
        source_mac=source_mac,
    )
