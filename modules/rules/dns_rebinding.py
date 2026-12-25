# modules/rules/dns_rebinding.py
"""Dış adın kısa sürede özel adrese dönmesi (DNS yeniden bağlama): SEC-DNS-REBIND-001."""
import ipaddress
import logging
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from typing import Final

import config
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.dns_names import compute_base_domain, is_infrastructure_name

logger = logging.getLogger(__name__)

_PUBLIC: Final[str] = "public"
_PRIVATE: Final[str] = "private"
_LOCAL_MACHINE: Final[str] = "local"  # 127.0.0.0/8, 0.0.0.0, ::1, ::
# Windows'un internet denetimi `dns.msftncsi.com` adını sorar: A kaydı genel, AAAA kaydı
# bu sabit iç adrestir. Her Windows makinesi günde birkaç kez aynı izi bırakır.
_WINDOWS_PROBE_ADDRESS: Final[str] = "fd3e:4f5a:5b81::1"
_MAX_NAME_IN_EVIDENCE: Final[int] = 80


@dataclass(frozen=True, slots=True)
class _Switch:
    """Bir adın genel adresten içerideki bir adrese dönüşü."""

    client: str
    server: str
    name: str
    public_ip: str
    public_time: float
    inner_ip: str
    inner_time: float


@lru_cache(maxsize=65536)
def _address_kind(ip: str) -> str | None:
    """Adresin yeniden bağlama açısından türü; ilgisizse (multicast, CGNAT, belge adresi) None."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    # `::ffff:192.168.1.1` AAAA kaydıyla da iç ağa ulaştırır.
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_loopback or address.is_unspecified:
        return _LOCAL_MACHINE
    if address.is_multicast:
        return None
    if address.is_global:
        return _PUBLIC
    if address.version == 4:
        inner = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
    else:
        # fe80::/10 yoktur: tarayıcı bu adrese arayüz adı olmadan bağlanamaz. Gerçek bir site
        # kendi AAAA kaydına yanlışlıkla böyle bir adres yazmıştı (n32).
        inner = ("fc00::/7",)
    return _PRIVATE if any(address in ipaddress.ip_network(network) for network in inner) else None


def _collect_switches(ctx: DetectionContext) -> list[_Switch]:
    """Aynı istemci, sunucu ve ad için genel adresin ardından gelen iç adresler."""
    time_window = config.DNS_REBIND_TIME_WINDOW_SECONDS
    replies = sorted(
        (
            packet for packet in ctx.dns_packets
            if packet.dns_answers and packet.dns_is_response and packet.epoch_time > 0
            and packet.src_ip and packet.dst_ip
        ),
        key=lambda packet: packet.epoch_time,
    )
    # Sunucu anahtarın parçasıdır: VPN'e bağlanan dizüstü aynı adı önce dış, sonra
    # şirket içi sunucuya sorar ve ikisi farklı yanıt verir (bölünmüş DNS).
    last_public: dict[tuple[str, str, str], tuple[str, float]] = {}
    switches: list[_Switch] = []
    for packet in replies:
        answers = [(_address_kind(ip), ip, name.lower().rstrip(".")) for ip, name in packet.dns_answers]
        # Önce genel adresler: ikisini AYNI yanıtta veren sunucu da yakalansın.
        for kind, ip, name in answers:
            if kind == _PUBLIC:
                last_public[(packet.dst_ip, packet.src_ip, name)] = (ip, packet.epoch_time)
        for kind, ip, name in answers:
            if kind not in (_PRIVATE, _LOCAL_MACHINE) or ip == _WINDOWS_PROBE_ADDRESS or is_infrastructure_name(name):
                continue
            seen = last_public.get((packet.dst_ip, packet.src_ip, name))
            if seen and packet.epoch_time - seen[1] < time_window:
                switches.append(
                    _Switch(packet.dst_ip, packet.src_ip, name, seen[0], seen[1], ip, packet.epoch_time)
                )
    return switches


def detect_dns_rebinding(ctx: DetectionContext) -> list[ThreatFinding]:
    """Aynı adın kısa sürede önce genel, sonra özel adres vermesini bulur.

    Saldırgan sayfasını genel adresten yükletir, sonra aynı adı kurbanın iç
    ağındaki bir cihaza çözdürür; tarayıcı ikisini aynı site saydığı için sayfa
    yönlendiricinin ya da yerel bir servisin yanıtını okuyabilir.

    Dış adın YALNIZ özel adres vermesi bulgu değildir: şirket içi DNS ve ev
    cihazlarının sertifikalı adları (`*.plex.direct`) hep böyledir. Sıra da
    önemlidir: ağa giriş sayfası (captive portal) önce özel, sonra genel verir.
    """
    logger.info("DNS yeniden bağlama kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    switches = _collect_switches(ctx)

    # Birbiriyle ilgisiz adlar aynı iç adrese dönüyorsa bu, engellenen siteleri tek
    # bir sayfaya yönlendiren sunucudur; ad başına bulgu üretmesin diye birleştirilir.
    domains_by_inner: dict[tuple[str, str], set[str]] = defaultdict(set)
    for switch in switches:
        domains_by_inner[(switch.client, switch.inner_ip)].add(compute_base_domain(switch.name))
    shared = {
        key for key, domains in domains_by_inner.items() if len(domains) >= config.DNS_REBIND_SHARED_DOMAIN_COUNT
    }
    groups: dict[tuple[str, str, bool], list[_Switch]] = defaultdict(list)
    for switch in switches:
        is_shared = (switch.client, switch.inner_ip) in shared
        target = switch.inner_ip if is_shared else compute_base_domain(switch.name)
        groups[(switch.client, target, is_shared)].append(switch)

    for (client, target, is_shared), events in groups.items():
        first = events[0]
        inner_ips = {event.inner_ip for event in events}
        reaches_network = any(_address_kind(ip) == _PRIVATE for ip in inner_ips)
        if is_shared:
            note = "Birbiriyle ilgisiz birçok ad aynı adrese döndüğü için bu büyük olasılıkla bir engelleme sayfasıdır."
        elif not reaches_network:
            note = "Adres makinenin kendisidir; reklam engelleyen DNS sunucuları da engelledikleri ada bunu yazar."
        else:
            note = "Bir web sayfası bu yolla iç ağdaki cihazlara erişebilir."
        findings.append(
            ThreatFinding(
                rule_id="SEC-DNS-REBIND-001",
                title="DNS Yeniden Bağlama Şüphesi",
                severity=ThreatSeverity.MEDIUM if reaches_network and not is_shared else ThreatSeverity.LOW,
                description=(
                    f"{client} adresinin sorduğu {first.name[:_MAX_NAME_IN_EVIDENCE]} adı önce genel "
                    f"({first.public_ip}), {first.inner_time - first.public_time:.1f} saniye sonra iç "
                    f"({first.inner_ip}) adrese çözüldü. {note}"
                ),
                evidence={
                    "rebind_count": len(events),
                    "dns_server": first.server,
                    "public_ip": first.public_ip,
                    "sampled_inner_ips": sorted(inner_ips)[:10],
                    "sampled_queries": sorted({event.name[:_MAX_NAME_IN_EVIDENCE] for event in events})[:10],
                    "time_window_seconds": config.DNS_REBIND_TIME_WINDOW_SECONDS,
                    "first_seen_epoch": first.public_time,
                    "last_seen_epoch": events[-1].inner_time,
                },
                source=client,
                destination=target if is_shared else first.inner_ip,
                timestamp=first.public_time,
            )
        )

    logger.info("DNS yeniden bağlama kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
