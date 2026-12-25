# modules/rules/rogue_dhcp.py
"""Sahte DHCP sunucusu kuralı: SEC-ROGUE-DHCP-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Final

import config
from modules.app_layer.dhcp import DhcpMessage
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)

_ROUTER: Final[str] = "ağ geçidi"
_DNS: Final[str] = "DNS sunucusu"
# Karşılaştırılan sunucu sayısı sınırlıdır; her yanıta başka sunucu adresi yazan
# bir araç maliyeti ikinci dereceden büyütemesin.
_MAX_SERVERS_PER_SCOPE: Final[int] = 16
_SAME_REQUEST_SECONDS: Final[int] = 10


@dataclass(frozen=True, slots=True)
class _Lease:
    """Bir sunucunun istemciye önerdiği ya da verdiği ayarlar."""

    epoch_time: float
    server: str
    client_mac: str
    transaction_id: int
    your_ip: str
    router: str | None
    dns_servers: tuple[str, ...]
    source: str | None  # paketin kaynağı; röle varsa sunucunun kendisi değildir


@dataclass(frozen=True, slots=True)
class _Conflict:
    """Sonradan görülen sunucunun, öncekiyle bağdaşmayan yanıtı."""

    lease: _Lease
    trusted: _Lease
    fields: tuple[str, ...]


def _collect_leases(ctx: DetectionContext) -> list[_Lease]:
    """Adres veren OFFER ve ACK mesajları, zamana göre sıralı."""
    leases = []
    for packet in ctx.packets:
        message = packet.app
        if not isinstance(message, DhcpMessage) or packet.epoch_time <= 0:
            continue
        # Adres vermeyen yanıt (ağdan kurulum sunucusu, INFORM yanıtı) ayarların
        # yalnız bir kısmını taşır ve ikinci DHCP sunucusu değildir.
        if message.message_type not in ("OFFER", "ACK") or message.your_ip is None:
            continue
        # Röle arkasında paketin kaynağı röledir; asıl sunucuyu mesaj söyler.
        server = message.server_id or packet.src_ip
        if server:
            leases.append(_Lease(
                packet.epoch_time, server, message.client_mac, message.transaction_id,
                message.your_ip, message.router, message.dns_servers, packet.src_ip,
            ))
    leases.sort(key=lambda lease: lease.epoch_time)
    return leases


def _conflicting_fields(first: _Lease, second: _Lease) -> tuple[str, ...]:
    """Bağdaşmayan ayarlar; yalnız bir tarafta bulunan ayar çelişki değildir."""
    fields = []
    if first.router and second.router and first.router != second.router:
        fields.append(_ROUTER)
    # Yedekli sunucular aynı listeyi farklı sırayla verebilir: ortak bir adres yeter.
    if first.dns_servers and second.dns_servers and set(first.dns_servers).isdisjoint(second.dns_servers):
        fields.append(_DNS)
    return tuple(fields)


def _find_impersonation(leases: list[_Lease]) -> list[_Conflict]:
    """Aynı isteğe aynı sunucu kimliğiyle verilmiş, birbiriyle çelişen iki yanıt.

    Sahte sunucu gerçek sunucunun kimliğini yazınca iki sunucu tek görünür. Oysa
    tek sunucu aynı isteğe saniyeler içinde iki ayrı ağ geçidi vermez. İki rölenin
    aynı sunucudan taşıdığı yanıtlar bunun dışındadır.
    """
    first_answers: dict[tuple[str, int, str], _Lease] = {}
    conflicts = []
    for lease in leases:
        first = first_answers.setdefault((lease.client_mac, lease.transaction_id, lease.server), lease)
        fields = _conflicting_fields(first, lease)
        relayed = lease.source != first.source and lease.server not in (lease.source, first.source)
        if fields and not relayed and lease.epoch_time - first.epoch_time < _SAME_REQUEST_SECONDS:
            conflicts.append(_Conflict(lease, first, fields))
    return conflicts


def _find_conflicts(leases: list[_Lease]) -> dict[str, list[_Conflict]]:
    """Önce görülen sunucu -> onunla çelişen yanıtlar.

    İki sunucu yalnız AYNI ağa hizmet ediyorsa karşılaştırılır: ya tek bir istemci
    isteğini ikisi birden yanıtlamıştır ya da aynı /24'ten adres dağıtıyorlardır.
    Röleli bir kayıtta her alt ağın kendi ağ geçidi vardır, o çelişki değildir.
    """
    time_window = config.ROGUE_DHCP_TIME_WINDOW_SECONDS
    first_seen: dict[str, float] = {}
    scopes: dict[tuple[str, str | int], dict[str, _Lease]] = defaultdict(dict)
    trusted_by_suspect: dict[str, str] = {}
    conflicts: dict[str, list[_Conflict]] = defaultdict(list)
    for lease in leases:
        first_seen.setdefault(lease.server, lease.epoch_time)
        network = lease.your_ip.rsplit(".", 1)[0]
        reported: set[str] = set()
        for key in ((lease.client_mac, lease.transaction_id), ("network", network)):
            servers = scopes[key]
            for other in servers.values():
                if other.server == lease.server or other.server in reported:
                    continue
                if lease.epoch_time - other.epoch_time >= time_window:
                    continue
                fields = _conflicting_fields(other, lease)
                if not fields:
                    continue
                reported.add(other.server)
                is_later = first_seen[lease.server] >= first_seen[other.server]
                suspect, trusted = (lease, other) if is_later else (other, lease)
                # Yedekli iki sunucuyla birden çelişen tek sahte sunucu tek olaydır.
                owner = trusted_by_suspect.setdefault(suspect.server, trusted.server)
                if owner == trusted.server:
                    conflicts[owner].append(_Conflict(suspect, trusted, fields))
            if lease.server in servers or len(servers) < _MAX_SERVERS_PER_SCOPE:
                servers[lease.server] = lease
    return conflicts


def detect_rogue_dhcp(ctx: DetectionContext) -> list[ThreatFinding]:
    """Aynı ağda bilinen sunucudan farklı ağ geçidi ya da DNS dağıtan DHCP sunucusunu bulur.

    İkinci sunucunun varlığı bulgu değildir: yedekli çiftler olağandır ve aynı
    ayarları dağıtır. Trafiği üstüne çekmek isteyen sunucu ise ağ geçidini ya da
    DNS'i DEĞİŞTİRMEK zorundadır.
    """
    logger.info("Sahte DHCP sunucusu kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    leases = _collect_leases(ctx)
    groups = list(_find_conflicts(leases).items())
    impersonated: dict[str, list[_Conflict]] = defaultdict(list)
    for event in _find_impersonation(leases):
        impersonated[event.lease.server].append(event)
    for trusted_server, events in groups + list(impersonated.items()):
        first = events[0]
        suspects = {event.lease.server for event in events}
        fields = sorted({name for event in events for name in event.fields})
        seen = [event.lease.epoch_time for event in events]
        findings.append(
            ThreatFinding(
                rule_id="SEC-ROGUE-DHCP-001",
                title="Sahte DHCP Sunucusu Şüphesi",
                severity=ThreatSeverity.HIGH if _ROUTER in fields else ThreatSeverity.MEDIUM,
                description=(
                    (
                        f"{trusted_server} DHCP sunucusunun kimliğiyle aynı isteğe çelişen yanıtlar verildi; "
                        "biri sunucuyu taklit ediyor olabilir "
                        if first.lease.server == trusted_server else
                        f"{first.lease.server} adresi, daha önce görülen {trusted_server} DHCP sunucusuyla aynı ağda "
                        "farklı ayar dağıttı "
                    ) + f" (çelişen: {', '.join(fields)}). Bu ayarı alan makinelerin trafiği başka "
                    "bir yere gidebilir. Ağa yanlışlıkla takılmış bir ev yönlendiricisi de aynı izi bırakır; ilk "
                    "görülen sunucunun meşru olduğu varsayımdır."
                ),
                evidence={
                    "rogue_server_count": len(suspects),
                    "conflicting_fields": fields,
                    "offered_router": first.lease.router,
                    "offered_dns_servers": list(first.lease.dns_servers[:10]),
                    "known_dhcp_server": trusted_server,
                    "known_dhcp_router": first.trusted.router,
                    "known_dns_servers": list(first.trusted.dns_servers[:10]),
                    "affected_client_count": len({event.lease.client_mac for event in events}),
                    "first_seen_epoch": min(seen),
                    "last_seen_epoch": max(seen),
                    "sampled_sources": sorted(suspects)[:10],
                },
                source=first.lease.server,
                destination=None,
                timestamp=min(seen),
            )
        )

    logger.info("Sahte DHCP sunucusu kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
