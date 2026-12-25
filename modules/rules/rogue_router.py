# modules/rules/rogue_router.py
"""Sahte IPv6 yönlendirici duyurusu kuralı: SEC-ROGUE-RA-001."""
import logging
from dataclasses import dataclass, field
from typing import Final

import config
from modules.app_layer.router_advert import RouterAdvert
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

# Her yeni yönlendirici en çok bu kadar öncekiyle karşılaştırılır; yavaş bir seller
# araç binlerce kimlik üretse de maliyet ikinci dereceden büyümez.
_MAX_COMPARED: Final[int] = 32
_EXTRA_DNS: Final[str] = "ek DNS sunucusu"

type _RouterKey = tuple[str, str | None]  # adres, duyurudaki MAC


@dataclass(slots=True)
class _Router:
    """Bir yönlendiricinin kayıt boyunca duyurdukları."""

    address: str
    mac: str | None
    first_seen: float
    last_seen: float
    advert_count: int = 0
    prefixes: set[str] = field(default_factory=set)
    dns_servers: set[str] = field(default_factory=set)
    first_dns: set[str] = field(default_factory=set)  # duyurularda ilk sırada olan; istemci önce onu kullanır


def _collect_adverts(ctx: DetectionContext) -> list[PacketInfo]:
    """İstemcinin yolunu ya da DNS'ini değiştiren duyurular, zamana göre sıralı.

    Ömrü 0 olan ve DNS vermeyen duyuru atılır: ev otomasyonu merkezleri (Thread
    sınır yönlendiricisi) kendi iç öneklerini böyle duyurur ve ağ geçidi olmaz.
    """
    return sorted(
        (
            packet for packet in ctx.app_packets
            if isinstance(packet.app, RouterAdvert) and packet.epoch_time > 0 and packet.src_ip
            and (packet.app.router_lifetime or packet.app.dns_servers)
        ),
        key=lambda packet: packet.epoch_time,
    )


def _router_key(packet: PacketInfo) -> _RouterKey:
    # MAC de kimliğin parçasıdır: saldırgan gerçek yönlendiricinin adresini kullanabilir.
    return packet.src_ip, packet.app.source_mac


def _flood_findings(adverts: list[PacketInfo]) -> tuple[list[ThreatFinding], set[_RouterKey]]:
    """(duyuru seli bulguları, sele katılan kimlikler)."""
    findings: list[ThreatFinding] = []
    flooders: set[_RouterKey] = set()
    time_window = config.RA_FLOOD_TIME_WINDOW_SECONDS
    for left, right, identities in slide_distinct_windows(
        adverts, time_window, config.RA_FLOOD_THRESHOLD, lambda packet: (_router_key(packet), packet.app.prefixes),
    ):
        window = adverts[left:right]
        flooders.update(router for router, _prefixes in identities)
        sources = {packet.src_ip for packet in window}
        findings.append(
            ThreatFinding(
                rule_id="SEC-ROGUE-RA-001",
                title="IPv6 Yönlendirici Duyurusu Seli",
                severity=ThreatSeverity.HIGH,
                description=(
                    f"{time_window} saniye içinde {len(identities)} farklı yönlendirici kimliği ya da ağ öneki "
                    "duyuruldu. Bir ağda bu kadar yönlendirici olmaz; duyuru seli makineleri yavaşlatır ve sahte "
                    "adreslerle doldurur."
                ),
                evidence={
                    "advert_identity_count": len(identities),
                    "distinct_source_count": len(sources),
                    "packet_count": len(window),
                    "time_window_seconds": time_window,
                    "first_seen_epoch": window[0].epoch_time,
                    "last_seen_epoch": window[-1].epoch_time,
                    "sampled_sources": sorted(sources)[:10],
                },
                source=next(iter(sources)) if len(sources) == 1 else "VARIOUS",
                destination=None,
                timestamp=window[0].epoch_time,
            )
        )
    return findings, flooders


def _collect_routers(adverts: list[PacketInfo], excluded: set[_RouterKey]) -> list[_Router]:
    """Yönlendiriciler, ilk görülme sırasıyla."""
    routers: dict[_RouterKey, _Router] = {}
    for packet in adverts:
        key = _router_key(packet)
        if key in excluded:
            continue
        router = routers.get(key)
        if router is None:
            router = routers[key] = _Router(*key, packet.epoch_time, packet.epoch_time)
        router.last_seen = packet.epoch_time
        router.advert_count += 1
        router.prefixes.update(packet.app.prefixes)
        router.dns_servers.update(packet.app.dns_servers)
        router.first_dns.update(packet.app.dns_servers[:1])
    return list(routers.values())


def _conflict_reasons(known: _Router, other: _Router) -> list[str]:
    """İki yönlendirici aynı anda etkin ve bağdaşmayan bilgi mi veriyor?

    Yedekli yönlendiriciler aynı öneki ve DNS'i duyurur; önekte bir ortak değer yeter.
    DNS'te yetmez: saldırgan kendi sunucusunu başa, meşru olanı arkasına yazabilir. Boş liste
    çelişki değildir: önek ya da DNS'i DHCPv6 dağıtıyor olabilir.
    """
    if other.first_seen - known.last_seen >= config.RA_OVERLAP_SECONDS:
        return []  # yönlendirici değiştirilmiş ya da makine başka ağa geçmiş
    reasons = []
    if known.dns_servers and other.dns_servers:
        if not other.first_dns <= known.dns_servers:
            reasons.append("DNS sunucusu")
        elif not known.first_dns <= other.dns_servers or not other.dns_servers <= known.dns_servers:
            reasons.append(_EXTRA_DNS)
    if known.prefixes and other.prefixes and known.prefixes.isdisjoint(other.prefixes):
        reasons.append("ağ öneki")
    return reasons


def detect_rogue_router(ctx: DetectionContext) -> list[ThreatFinding]:
    """Bilinen yönlendiriciyle çelişen duyuruları ve duyuru selini bulur.

    Duyurular doğrulanmaz: yerel ağdaki her makine kendini ağ geçidi ya da DNS
    sunucusu ilan edebilir ve istemciler hemen ona uyar. Ağda ikinci bir
    yönlendirici olması tek başına bulgu değildir; verdiği bilgi de çelişmelidir.
    """
    logger.info("Sahte yönlendirici duyurusu kuralı çalıştırılıyor...")
    adverts = _collect_adverts(ctx)
    findings, flooders = _flood_findings(adverts)

    known: list[_Router] = []
    rivals: list[tuple[_Router, _Router, list[str]]] = []  # yeni, önceki, çelişen bilgiler
    for router in _collect_routers(adverts, flooders):
        for earlier in known:
            if reasons := _conflict_reasons(earlier, router):
                rivals.append((router, earlier, reasons))
                break
        if len(known) < _MAX_COMPARED:
            known.append(router)

    if rivals:
        rogue, trusted, _reasons = rivals[0]
        reasons = sorted({reason for _router, _earlier, found in rivals for reason in found})
        findings.append(
            ThreatFinding(
                rule_id="SEC-ROGUE-RA-001",
                title="Çelişen IPv6 Yönlendirici Duyuruları",
                severity=ThreatSeverity.LOW if reasons == [_EXTRA_DNS] else ThreatSeverity.MEDIUM,
                description=(
                    f"{rogue.address} adresi kendini IPv6 yönlendiricisi olarak duyurdu ama daha önce görülen "
                    f"{trusted.address} yönlendiricisinden farklı bilgi verdi (çelişen: {', '.join(reasons)}). "
                    "Trafiği üstüne çekmek isteyen bir makine olabilir; iki internet bağlantısı olan ağ ya da "
                    "bağlantı paylaşan bir bilgisayar da bu izi bırakır. İlk görülenin meşru olduğu varsayımdır."
                ),
                evidence={
                    "rogue_router_count": len(rivals),
                    "conflicting_fields": reasons,
                    "rogue_mac": rogue.mac,
                    "rogue_prefixes": sorted(rogue.prefixes)[:10],
                    "rogue_dns_servers": sorted(rogue.dns_servers)[:10],
                    "known_router": trusted.address,
                    "known_prefixes": sorted(trusted.prefixes)[:10],
                    "known_dns_servers": sorted(trusted.dns_servers)[:10],
                    "packet_count": sum(router.advert_count for router, _earlier, _found in rivals),
                    "first_seen_epoch": rogue.first_seen,
                    "last_seen_epoch": max(router.last_seen for router, _earlier, _found in rivals),
                    "sampled_sources": sorted({router.address for router, _earlier, _found in rivals})[:10],
                },
                source=rogue.address,
                destination=None,
                timestamp=rogue.first_seen,
            )
        )

    logger.info("Sahte yönlendirici duyurusu kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
