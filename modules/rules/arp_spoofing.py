# modules/rules/arp_spoofing.py
"""ARP sahteciliği kuralı: SEC-ARP-SPOOF-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass
from itertools import combinations, pairwise
from typing import Final

import config
from modules.app_layer.arp import ArpMessage
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import share_network
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)

_NO_IP: Final[str] = "0.0.0.0"  # henüz adresi olmayan makinenin yoklaması
_EMPTY_MACS: Final[frozenset[str]] = frozenset({"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})
# Yedekli yönlendiricilerin ortak sanal MAC'leri (VRRP/CARP, VRRPv6, HSRP 1 ve 2, GLBP).
# Ağ geçidi adresi cihazın kendi MAC'i ile bunun arasında gidip gelebilir; bu yüzden önem
# düşürülür ama susturulmaz: saldırganın MAC'ini bu önekle değiştirmesi tek komuttur.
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
    # Yeni sahip adresi bütün ağa kendisi mi duyurdu (gratuitous ARP)?
    is_announced: bool


def _is_virtual(mac: str) -> bool:
    return mac.startswith(_VIRTUAL_ROUTER_PREFIXES)


def _collect_takeovers(ctx: DetectionContext) -> tuple[list[_Takeover], dict[str, set[str]]]:
    """(zamana göre sıralı el değiştirmeler, MAC -> üstlendiği IP'ler)."""
    claims = sorted(
        (
            (packet.epoch_time, packet.app.sender_ip, packet.app.sender_mac, packet.app.is_gratuitous)
            for packet in ctx.app_packets
            if isinstance(packet.app, ArpMessage) and packet.epoch_time > 0
        ),
        key=lambda claim: claim[0],
    )
    owner: dict[str, str] = {}
    claimed: dict[str, set[str]] = defaultdict(set)
    takeovers: list[_Takeover] = []
    for epoch_time, ip, mac, is_announced in claims:
        if ip == _NO_IP or mac in _EMPTY_MACS:
            continue
        claimed[mac].add(ip)
        previous = owner.get(ip)
        if previous is not None and previous != mac:
            takeovers.append(_Takeover(epoch_time, ip, previous, mac, is_announced))
        owner[ip] = mac
    return takeovers, claimed


@dataclass(frozen=True, slots=True)
class _Forgery:
    """Kimsenin sormadığı ve tek makineye gönderilen ARP yanıtı ya da kendi iddiasını yalanlayan istek."""

    epoch_time: float
    mac: str
    ip: str
    target_ip: str


def _collect_messages(ctx: DetectionContext) -> list[tuple[float, ArpMessage]]:
    return sorted(
        (
            (packet.epoch_time, packet.app) for packet in ctx.app_packets
            if isinstance(packet.app, ArpMessage) and packet.epoch_time > 0
            and packet.app.sender_mac not in _EMPTY_MACS
        ),
        key=lambda item: item[0],
    )


def _collect_unsolicited(messages: list[tuple[float, ArpMessage]]) -> list[_Forgery]:
    """Sorusu görülmemiş yanıtlar.

    Yalnız soruları da gören kayıtta aranır: hiç istek yoksa kayıt tek yönlüdür
    ve her yanıt sorulmamış görünür.
    """
    asked: dict[tuple[str, str], float] = {}
    unsolicited = []
    for epoch_time, message in messages:
        if not message.is_reply:
            asked[(message.sender_ip, message.target_ip)] = epoch_time
        elif not message.is_gratuitous and message.target_ip != _NO_IP:
            question = asked.get((message.target_ip, message.sender_ip))
            if question is None or epoch_time - question > config.ARP_REQUEST_ANSWER_SECONDS:
                unsolicited.append(_Forgery(epoch_time, message.sender_mac, message.sender_ip, message.target_ip))
    return unsolicited


def _collect_self_contradictions(messages: list[tuple[float, ArpMessage]]) -> list[_Forgery]:
    """Bir adresin sahibi olduğunu söyleyip sonra aynı adresi ağa soran makineler.

    Zehirleyen makine kurbana "ağ geçidi benim" der ama gerçek ağ geçidini bulmak
    için kendi adresiyle yine sorar. Adres arada başka bir makineye geçtiyse
    (yedekli çift) sorması olağandır.
    """
    owner: dict[str, tuple[str, float]] = {}
    result = []
    for epoch_time, message in messages:
        if not message.is_reply and message.sender_ip != message.target_ip and message.sender_ip != _NO_IP:
            mac, claimed_at = owner.get(message.target_ip, ("", 0.0))
            if mac == message.sender_mac and epoch_time - claimed_at < config.ARP_SPOOF_IDLE_SECONDS:
                result.append(_Forgery(epoch_time, mac, message.target_ip, message.sender_ip))
        owner[message.sender_ip] = (message.sender_mac, epoch_time)
    return result


def _forgery_finding(mac: str, ips: set[str], own: set[str], events: list[_Forgery], reason: str,
                     severity: ThreatSeverity) -> ThreatFinding:
    return ThreatFinding(
        rule_id="SEC-ARP-SPOOF-001",
        title="ARP Sahteciliği Şüphesi: Sahibi Olmadığı Adresi Üstlenme",
        severity=severity,
        description=(
            f"{mac} donanım adresi {', '.join(sorted(ips)[:3])} adresinin kendisinde olduğunu söyledi; {reason}"
        ),
        evidence={
            "attacker_mac": mac,
            "claimed_ip_count": len(ips),
            "claimed_ips": sorted(ips)[:10],
            "forged_message_count": len(events),
            "first_seen_epoch": events[0].epoch_time,
            "last_seen_epoch": events[-1].epoch_time,
        },
        source=next(iter(own)) if len(own) == 1 else mac,
        destination=None,
        timestamp=events[0].epoch_time,
    )


def _find_forgeries(
    messages: list[tuple[float, ArpMessage]], claimed: dict[str, set[str]], takeovers: list[_Takeover],
    reported: set[str],
) -> list[ThreatFinding]:
    """MAC değişimi hiç görülmeden ya da bir kez görülerek süren sahtecilik.

    Kayıt saldırı başladıktan sonra açıldıysa ya da yalnız tek yön zehirleniyorsa
    adresin sahibi değişmiş görünmez; iz yanıtların kendisindedir.
    """
    # Tartışmalı adres -> ilk görülen sahibi. Adresini savunan gerçek sahip suçlanmaz.
    first_owner: dict[str, str] = {}
    for event in takeovers:
        first_owner.setdefault(event.ip, event.old_mac)
    has_requests = any(not message.is_reply for _time, message in messages)
    findings = []

    by_mac: dict[str, list[_Forgery]] = defaultdict(list)
    for event in _collect_unsolicited(messages):
        by_mac[event.mac].append(event)
    for mac, events in by_mac.items():
        if mac in reported:
            continue
        directions = {(event.ip, event.target_ip) for event in events}
        mutual = {ip for ip, target in directions if (target, ip) in directions}
        repeated = {
            ip for ip in {event.ip for event in events}
            if sum(event.ip == ip for event in events) >= config.ARP_SPOOF_MIN_UNSOLICITED
            and (first_owner[ip] != mac if ip in first_owner else len(claimed[mac]) >= 2)
        }
        if mutual and has_requests:
            ips, severity = mutual, ThreatSeverity.HIGH
            reason = (
                "iki tarafa da ötekinin adresini, kimse sormadan bildirdi. Aralarındaki trafik onun üzerinden geçer."
            )
        elif repeated:
            ips, severity = repeated, ThreatSeverity.LOW if _is_virtual(mac) else ThreatSeverity.MEDIUM
            reason = (
                "aynı yanıtı kimse sormadan defalarca gönderdi. arpspoof ve benzeri araçlar kurbanın tablosunu "
                "böyle zehirli tutar."
            )
        else:
            continue
        reported.add(mac)
        findings.append(_forgery_finding(mac, ips, claimed[mac] - ips, events, reason, severity))

    contradictions: dict[str, list[_Forgery]] = defaultdict(list)
    for event in _collect_self_contradictions(messages):
        contradictions[event.mac].append(event)
    for mac, events in contradictions.items():
        if mac in reported:
            continue
        ips = {event.ip for event in events}
        reason = "ardından başka bir adresle aynı IP'yi ağa sordu. Adresin gerçek sahibi kendini aramaz."
        severity = ThreatSeverity.LOW if _is_virtual(mac) else ThreatSeverity.MEDIUM
        findings.append(_forgery_finding(mac, ips, claimed[mac] - ips, events, reason, severity))
    return findings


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
    # Yönlendirici aynı sanal MAC'i her alt ağda kullanabilir; araya giren ise kurbanla ağ
    # geçidinin, yani tek bir ağın adreslerini alır.
    same_network = any(share_network(first, second) for first, second in combinations(sorted(taken)[:32], 2))
    return ThreatFinding(
        rule_id="SEC-ARP-SPOOF-001",
        title="ARP Sahteciliği: Araya Girme",
        severity=ThreatSeverity.LOW if _is_virtual(mac) and not same_network else ThreatSeverity.HIGH,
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


def _is_failover(episode: list[_Takeover], contradicting: set[str]) -> bool:
    """keepalived gibi bir yedek çiftin devri mi: her devir duyurulmuş ve adres bir süre elde tutulmuş.

    Zehirleme de duyuruyla yapılabilir; bu yüzden bulgu susmaz, önemi düşer. Gerçek sahibin
    sıradan bir ARP'ı araya girince ya da taraflardan biri üstlendiği adresi ağa sorunca koşul
    bozulur. Gerçek sahibin adresini kendisi "geri duyuran" saldırgan yine LOW kalır.
    """
    if any(mac in contradicting for event in episode for mac in (event.old_mac, event.new_mac)):
        return False
    return all(event.is_announced for event in episode) and all(
        later.epoch_time - earlier.epoch_time >= config.ARP_FAILOVER_MIN_HOLD_SECONDS
        for earlier, later in pairwise(episode)
    )


def _contested_finding(ip: str, episode: list[_Takeover], is_failover: bool) -> ThreatFinding:
    macs = {mac for event in episode for mac in (event.old_mac, event.new_mac)}
    is_redundant = any(map(_is_virtual, macs))
    return ThreatFinding(
        rule_id="SEC-ARP-SPOOF-001",
        title="Bir IP Adresi İçin Çekişen Donanım Adresleri",
        severity=ThreatSeverity.LOW if is_redundant or is_failover else ThreatSeverity.MEDIUM,
        description=(
            f"{ip} adresinin donanım adresi {len(macs)} farklı değer arasında {len(episode)} kez değişti. "
            "Biri adresi taklit ediyor olabilir; aynı sabit IP'nin iki makineye verilmesi ve yükü birden çok "
            "ağ kartına dağıtan sunucu da bu izi bırakır."
            + (" MAC'lerden biri yedekli yönlendirici (VRRP, HSRP) önekli; olağan da olabilir." if is_redundant
               else " Her değişim ağa duyuruldu ve adres bir süre elde tutuldu; yedek sunucu (keepalived) devri "
                    "büyük olasılıkla budur." if is_failover else "")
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

    Değişimin görülmediği saldırılar için bkz. `_find_forgeries`.
    """
    logger.info("ARP sahteciliği kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    takeovers, claimed = _collect_takeovers(ctx)

    by_mac: dict[str, list[_Takeover]] = defaultdict(list)
    for event in takeovers:
        by_mac[event.new_mac].append(event)
    explained: set[_Takeover] = set()
    contested_macs: set[str] = set()
    for mac, events in by_mac.items():
        for episode in _split_episodes(events):
            if len({event.ip for event in episode}) >= 2 and len({event.old_mac for event in episode}) >= 2:
                findings.append(_interception_finding(mac, episode, claimed[mac]))
                explained.update(episode)

    messages = _collect_messages(ctx)
    contradicting = {(event.mac, event.ip) for event in _collect_self_contradictions(messages)}
    by_ip: dict[str, list[_Takeover]] = defaultdict(list)
    for event in takeovers:
        by_ip[event.ip].append(event)
    for ip, events in by_ip.items():
        for episode in _split_episodes(events):
            # Saldırganın aldığı IP'yi gerçek sahibi geri alır; aynı olay ikinci kez yazılmaz.
            # Hepsi sanal MAC ise yükü yönlendiriciler arasında dağıtan GLBP'dir.
            if all(_is_virtual(event.old_mac) and _is_virtual(event.new_mac) for event in episode):
                continue
            if len(episode) >= config.ARP_SPOOF_MIN_CHANGES and explained.isdisjoint(episode):
                is_failover = _is_failover(episode, {mac for mac, asked in contradicting if asked == ip})
                findings.append(_contested_finding(ip, episode, is_failover))
                # Devir görünümü, aynı MAC'in başka adresteki sahte yanıtlarını örtmesin.
                if not is_failover:
                    contested_macs.update(findings[-1].evidence["sampled_macs"])

    reported = {event.new_mac for event in explained} | contested_macs
    findings += _find_forgeries(messages, claimed, takeovers, reported)

    logger.info("ARP sahteciliği kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
