# modules/rules/arp_spoofing.py
"""ARP sahteciliği kuralı: SEC-ARP-SPOOF-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Final

import config
from modules.app_layer.arp import ArpMessage
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)

_NO_IP: Final[str] = "0.0.0.0"  # henüz adresi olmayan makinenin yoklaması
_EMPTY_MACS: Final[frozenset[str]] = frozenset({"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})
# Yedekli yönlendiricilerin ortak sanal MAC'leri (VRRP/CARP, VRRPv6, HSRP 1 ve 2, GLBP).
# Aynı IP için hem cihazın kendi MAC'i hem bu görünebilir; sahtecilik değildir.
_VIRTUAL_ROUTER_PREFIXES: Final[tuple[str, ...]] = (
    "00:00:5e:00:01:", "00:00:5e:00:02:", "00:00:0c:07:ac:", "00:00:0c:9f:f", "00:07:b4:00:",
)


@dataclass(frozen=True, slots=True)
class _Takeover:
    """Bir IP'nin bilinen MAC'inin değişmesi."""

    epoch_time: float
    ip: str
    old_mac: str
    new_mac: str


def _collect_takeovers(ctx: DetectionContext) -> tuple[list[_Takeover], dict[str, set[str]]]:
    """(zamana göre sıralı el değiştirmeler, MAC -> üstlendiği IP'ler)."""
    claims = sorted(
        (
            (packet.epoch_time, packet.app.sender_ip, packet.app.sender_mac)
            for packet in ctx.packets
            if isinstance(packet.app, ArpMessage) and packet.epoch_time > 0
        ),
        key=lambda claim: claim[0],
    )
    owner: dict[str, str] = {}
    claimed: dict[str, set[str]] = defaultdict(set)
    takeovers: list[_Takeover] = []
    for epoch_time, ip, mac in claims:
        if ip == _NO_IP or mac in _EMPTY_MACS or mac.startswith(_VIRTUAL_ROUTER_PREFIXES):
            continue
        claimed[mac].add(ip)
        previous = owner.get(ip)
        if previous is not None and previous != mac:
            takeovers.append(_Takeover(epoch_time, ip, previous, mac))
        owner[ip] = mac
    return takeovers, claimed


def _split_episodes(events: list[_Takeover]) -> list[list[_Takeover]]:
    """Aralarında uzun sessizlik olmayan olayları birleştirir.

    Kayan pencere yerine bölüm kullanılır: saatlerce süren tek saldırı tek bulgu
    olur ve koşulu tutmayan bir pencere, ardından gelen olayları yutmaz.
    """
    episodes: list[list[_Takeover]] = []
    for event in events:
        if episodes and event.epoch_time - episodes[-1][-1].epoch_time < config.ARP_SPOOF_IDLE_SECONDS:
            episodes[-1].append(event)
        else:
            episodes.append([event])
    return episodes


def _interception_finding(mac: str, episode: list[_Takeover], claimed: set[str]) -> ThreatFinding:
    taken = {event.ip for event in episode}
    # Başkasından almadığı tek adres kendisinindir; birden çoksa hangisi olduğu bilinmez.
    own = claimed - taken
    source = next(iter(own)) if len(own) == 1 else mac
    return ThreatFinding(
        rule_id="SEC-ARP-SPOOF-001",
        title="ARP Sahteciliği: Araya Girme",
        severity=ThreatSeverity.HIGH,
        description=(
            f"{mac} donanım adresi, daha önce başka makinelere ait olan {len(taken)} IP adresini kısa sürede "
            "üstlendi. İki tarafın adresini birden üstlenen makine aralarındaki trafiği üzerinden geçirebilir."
        ),
        evidence={
            "attacker_mac": mac,
            "claimed_ip_count": len(taken),
            "claimed_ips": sorted(taken)[:10],
            "previous_macs": sorted({event.old_mac for event in episode})[:10],
            "mac_change_count": len(episode),
            "first_seen_epoch": episode[0].epoch_time,
            "last_seen_epoch": episode[-1].epoch_time,
        },
        source=source,
        destination=None,
        timestamp=episode[0].epoch_time,
    )


def _contested_finding(ip: str, episode: list[_Takeover]) -> ThreatFinding:
    macs = {mac for event in episode for mac in (event.old_mac, event.new_mac)}
    return ThreatFinding(
        rule_id="SEC-ARP-SPOOF-001",
        title="Bir IP Adresi İçin Çekişen Donanım Adresleri",
        severity=ThreatSeverity.MEDIUM,
        description=(
            f"{ip} adresinin donanım adresi {len(macs)} farklı değer arasında {len(episode)} kez değişti. "
            "Biri adresi taklit ediyor olabilir; aynı sabit IP'nin iki makineye verilmesi ve yükü birden çok "
            "ağ kartına dağıtan sunucu da bu izi bırakır."
        ),
        evidence={
            "contested_ip": ip,
            "mac_change_count": len(episode),
            "sampled_macs": sorted(macs)[:10],
            "first_seen_epoch": episode[0].epoch_time,
            "last_seen_epoch": episode[-1].epoch_time,
        },
        # Hangi MAC'in gerçek sahibi olduğu kayıttan bilinemez; kimse suçlanmaz.
        source=ip,
        destination=None,
        timestamp=episode[0].epoch_time,
    )


def detect_arp_spoofing(ctx: DetectionContext) -> list[ThreatFinding]:
    """IP-MAC eşlemesinin saldırıya benzer biçimde değişmesini bulur.

    MAC'in BİR KEZ değişmesi bulgu değildir: DHCP adresi başka makineye verir,
    yedek sunucu devreye girer, ağ kartı değişir. İki iz aranır:

    * HIGH: tek MAC'in, kısa sürede FARKLI makinelerden farklı IP'ler alması
      (kurban ile ağ geçidi). Devreye giren yedek sunucu birkaç IP'yi birden
      alabilir ama hepsini aynı eski makineden alır.
    * MEDIUM: bir IP'nin MAC'ler arasında gidip gelmesi; saldırgan ve gerçek
      sahip sırayla kendini duyurur.
    """
    logger.info("ARP sahteciliği kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    takeovers, claimed = _collect_takeovers(ctx)

    by_mac: dict[str, list[_Takeover]] = defaultdict(list)
    for event in takeovers:
        by_mac[event.new_mac].append(event)
    explained: set[_Takeover] = set()
    for mac, events in by_mac.items():
        for episode in _split_episodes(events):
            if len({event.ip for event in episode}) >= 2 and len({event.old_mac for event in episode}) >= 2:
                findings.append(_interception_finding(mac, episode, claimed[mac]))
                explained.update(episode)

    by_ip: dict[str, list[_Takeover]] = defaultdict(list)
    for event in takeovers:
        by_ip[event.ip].append(event)
    for ip, events in by_ip.items():
        for episode in _split_episodes(events):
            # Saldırganın aldığı IP'yi gerçek sahibi geri alır; aynı olay ikinci kez yazılmaz.
            if len(episode) >= config.ARP_SPOOF_MIN_CHANGES and explained.isdisjoint(episode):
                findings.append(_contested_finding(ip, episode))

    logger.info("ARP sahteciliği kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
