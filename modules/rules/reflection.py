# modules/rules/reflection.py
"""
Yansıtma saldırılarını bulan ortak hesap.

İki kural kullanır: SEC-AMPLIFICATION-001 bulguyu yazar, port taraması kuralı ise kurbana
yanıt yağdıran aracı sunucuları tarayıcı saymaz.
"""
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Final

import config
from modules.models import PacketInfo
from modules.rules.connections import is_external_host, share_network
from modules.rules.windows import RunningTotal, slide_distinct_windows


@dataclass(frozen=True, slots=True)
class Reflection:
    """Tek bir zaman penceresinde kurbana gelen istenmemiş yanıtlar."""

    victim: str
    service_port: int
    servers: frozenset[str]
    packets: tuple[PacketInfo, ...]
    total_bytes: int


_LOCAL_NETWORK: Final = re.compile(r"10\.|192\.168\.|169\.254\.|255\.|172\.(?:1[6-9]|2\d|3[01])\.")


def _is_group_address(ip: str, other: str) -> bool:
    """Bir istekle birden çok makineye seslenen adres mi? (çoklu yayın ya da ağ yayını)

    `ipaddress` yerine metne bakılır: bu denetim her farklı istek için çalışır. `.255` ile biten
    adres, /24'ten geniş genel ağlarda sıradan bir makinedir; oradaki kurban hiç görünmüyordu.
    `other` konuştuğu taraftır: aynı /24'teyse adres ağ yayınıdır.
    """
    if ":" in ip:
        return ip.lower().startswith("ff")
    first, _, _ = ip.partition(".")
    if ip.endswith(".255"):
        return _LOCAL_NETWORK.match(ip) is not None or (":" not in other and share_network(ip, other))
    return first.isdigit() and 224 <= int(first) <= 239


def find_reflections(packets: list[PacketInfo]) -> list[Reflection]:
    """Kurbanın istemediği büyük UDP yanıtlarının çok sayıda sunucudan geldiği pencereler."""
    found: list[Reflection] = []
    time_window = config.AMPLIFICATION_TIME_WINDOW_SECONDS
    ports = config.AMPLIFICATION_PORTS

    # (isteyen, sunucu, port) ve grup adresine sorulanlar için (isteyen, port).
    requests: set[tuple[str, str, int]] = set()
    group_requests: set[tuple[str, int]] = set()
    for pkt in packets:
        if pkt.transport_protocol == "UDP" and pkt.src_ip and pkt.dst_ip and pkt.dst_port in ports:
            request = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
            if request not in requests:
                requests.add(request)
                if _is_group_address(pkt.dst_ip, pkt.src_ip):
                    group_requests.add((pkt.src_ip, pkt.dst_port))

    replies: dict[tuple[str, int], list[PacketInfo]] = defaultdict(list)
    # Büyük yanıt IP parçalarına bölünür; ilk olmayan parçada port yoktur ama hacmin çoğu oradadır.
    fragments: dict[tuple[str, str], list[tuple[float, int]]] = defaultdict(list)
    for pkt in packets:
        if pkt.transport_protocol == "UDP" and pkt.src_port is None and pkt.src_ip and pkt.dst_ip:
            fragments[pkt.src_ip, pkt.dst_ip].append((pkt.epoch_time, pkt.length))
        if (
            pkt.transport_protocol != "UDP" or pkt.src_port not in ports
            or not pkt.src_ip or not pkt.dst_ip or pkt.epoch_time <= 0
            or (pkt.dst_ip, pkt.src_ip, pkt.src_port) in requests
        ):
            continue
        # NTP istemcisi ve eski DNS çözücüleri isteği de servis portundan gönderir;
        # sunucuya gelen bu küçük paketler yanıt değildir.
        if pkt.dst_port == pkt.src_port and pkt.length < config.AMPLIFICATION_SAME_PORT_MIN_BYTES:
            continue
        replies[pkt.dst_ip, pkt.src_port].append(pkt)

    fragment_totals = {pair: RunningTotal(parts) for pair, parts in fragments.items()}

    for (dst_ip, service_port), received in replies.items():
        if len(received) < config.AMPLIFICATION_SERVER_THRESHOLD or _is_group_address(
            dst_ip, received[0].src_ip or ""
        ):
            continue
        if (dst_ip, service_port) in group_requests:
            # SSDP ve benzerinde tek çoklu yayın isteğine ağdaki her cihaz yanıt
            # verir. Dış sunucular o isteği alamaz, yanıtları istenmemiş sayılır.
            local = {
                ip for ip in {p.src_ip for p in received if p.src_ip}
                if not is_external_host(ip) or share_network(ip, dst_ip)
            }
            received = [p for p in received if p.src_ip not in local]

        received.sort(key=lambda p: p.epoch_time)
        for left, right, servers in slide_distinct_windows(
            received, time_window, config.AMPLIFICATION_SERVER_THRESHOLD, lambda p: p.src_ip
        ):
            window = received[left:right]
            total_bytes = sum(p.length for p in window) + sum(
                fragment_totals[pair].between(window[0].epoch_time, window[-1].epoch_time + 1)
                for server in servers if (pair := (str(server), dst_ip)) in fragment_totals
            )
            if total_bytes < config.AMPLIFICATION_MIN_BYTES:
                continue
            found.append(Reflection(dst_ip, service_port, frozenset(map(str, servers)), tuple(window), total_bytes))
    return found
