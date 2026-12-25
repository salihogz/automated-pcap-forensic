# modules/rules/cryptomining.py
"""Kripto para madenciliği kuralı: SEC-CRYPTOMINING-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import Final

import config
from modules.app_layer.reader import TlsHandshake
from modules.app_layer.stratum import RESULT, StratumMessage
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.dns_names import dns_client
from modules.rules.flows import Flow

logger = logging.getLogger(__name__)

_MAX_SAMPLES: Final[int] = 10
_MAX_NAME: Final[int] = 100
_WEB_PORTS: Final[frozenset[int]] = frozenset({80, 443})
# Havuzun tanıtım sitesi. Siteyi okuyan kişi madencilik yapıyor sayılmaz.
_WEBSITE_LABELS: Final[frozenset[str]] = frozenset({"", "www", "blog", "docs", "help", "support", "forum"})


@dataclass(slots=True)
class _Activity:
    """Tek bir makinenin havuzlarla ilgili izleri."""

    names: set[str] = field(default_factory=set)
    connections: list[Flow] = field(default_factory=list)
    # Stratum konuşulan (sunucu, port) çiftleri; havuzun adı bilinmese de kanıttır.
    pools: set[tuple[str, int]] = field(default_factory=set)
    stratum_count: int = 0
    first_seen: float = float("inf")
    last_seen: float = 0.0

    def seen(self, moment: float) -> None:
        self.first_seen = min(self.first_seen, moment)
        self.last_seen = max(self.last_seen, moment)


def _pool_domain(name: str, pools: frozenset[str]) -> str | None:
    """Adın ait olduğu havuz alan adı.

    Etiket sınırında karşılaştırılır: "notnanopool.org" ya da
    "nanopool.org.ornek.com" eşleşmez.
    """
    labels = name.split(".")
    for size in (2, 3):
        candidate = ".".join(labels[-size:])
        if candidate in pools:
            return candidate
    return None


def _is_mining_host(name: str, pools: frozenset[str]) -> bool:
    """Ad, havuzun tanıtım sitesi değil de madencilik sunucusu gibi mi?"""
    domain = _pool_domain(name, pools)
    return domain is not None and name.removesuffix(domain).rstrip(".") not in _WEBSITE_LABELS


def _collect_names(ctx: DetectionContext, pools: frozenset[str], machines: dict[str, _Activity]) -> None:
    """Havuz sunucusu adını soran ya da o adla TLS bağlantısı açan makineler."""
    # Kurumun DNS sunucusu istemcilerin sorularını kendi adına yineler. Yanıt
    # veren adres bu yüzden sorgu sahibi sayılmaz; asıl soran istemci sayılır.
    resolvers = {packet.src_ip for packet in ctx.packets if packet.dns_is_response}
    for raw_name, packets in ctx.query_domains.items():
        name = raw_name.rstrip(".")
        if not _is_mining_host(name, pools):
            continue
        for packet in packets:
            client = dns_client(packet)
            if client is not None and client not in resolvers and packet.epoch_time > 0:
                machines[client].names.add(name)
                machines[client].seen(packet.epoch_time)

    for packet in ctx.packets:
        app = packet.app
        if not isinstance(app, TlsHandshake) or app.client_hello is None or not app.client_hello.sni:
            continue
        name = app.client_hello.sni.lower().rstrip(".")
        if packet.src_ip is not None and packet.epoch_time > 0 and _is_mining_host(name, pools):
            machines[packet.src_ip].names.add(name)
            machines[packet.src_ip].seen(packet.epoch_time)


def _collect_connections(ctx: DetectionContext, pools: frozenset[str], machines: dict[str, _Activity]) -> None:
    """Havuz adresine web dışı bir porttan kurulan bağlantılar.

    Port listesi tutulmaz: 3333 ya da 4444 tek başına kanıt değildir, adı bilinen
    bir havuzun web dışındaki HER portu ise anlamlıdır. Burada çıplak alan adı da
    kabul edilir, çünkü bazı havuzlar site ile madencilik için aynı adı kullanır.
    """
    pool_addresses = {
        ip for ip, names in ctx.resolved_names.items() if any(_pool_domain(name, pools) for name in names)
    }
    if not pool_addresses:
        return
    for flow in ctx.flows:
        if flow.protocol == "TCP" and flow.dst_ip in pool_addresses and flow.dst_port not in _WEB_PORTS:
            activity = machines[flow.src_ip]
            activity.connections.append(flow)
            activity.names |= {name for name in ctx.resolved_names[flow.dst_ip] if _pool_domain(name, pools)}
            activity.seen(flow.first_seen)


def _is_public(address: str) -> bool:
    return ip_address(address).is_global


def _collect_stratum(ctx: DetectionContext, machines: dict[str, _Activity]) -> None:
    """Madencilik protokolünü konuşan makineler. Rol yöntem adından bellidir, SYN gerekmez.

    İnternetten bir iç makineye gelen ve havuz gibi yanıtlanmayan çağrı sayılmaz: açık
    madencilik servisi arayan tarayıcılar her adrese `mining.subscribe` gönderir. Yanıt
    varsa iç makine gerçekten havuz ya da vekildir ve konuşma bildirilir.
    """
    answering = {
        (packet.src_ip, packet.src_port, packet.dst_ip) for packet in ctx.packets
        if isinstance(packet.app, StratumMessage) and not packet.app.from_miner
    }
    for packet in ctx.packets:
        app = packet.app
        if not isinstance(app, StratumMessage) or app.method == RESULT or packet.epoch_time <= 0:
            continue
        miner, pool, port = (
            (packet.src_ip, packet.dst_ip, packet.dst_port) if app.from_miner
            else (packet.dst_ip, packet.src_ip, packet.src_port)
        )
        if miner is None or pool is None or port is None:
            continue
        if _is_public(miner) and not _is_public(pool) and (pool, port, miner) not in answering:
            continue
        activity = machines[miner]
        activity.pools.add((pool, port))
        activity.stratum_count += 1
        activity.seen(packet.epoch_time)


def detect_cryptomining(ctx: DetectionContext) -> list[ThreatFinding]:
    """Bilinen madencilik havuzlarıyla ilgisi olan makineleri bulur; makine başına tek bulgu.

    Yalnız ad sorgusu ya da TLS adı LOW, havuza web dışı porttan KURULMUŞ bağlantı
    MEDIUM önemdedir. Makine sahibi bilerek madencilik yapıyor olabilir; ağ kaydı
    izinli olanı izinsizden ayırmaz.
    """
    logger.info("Kripto madenciliği kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    pools = frozenset(config.CRYPTOMINING_POOL_DOMAINS)
    machines: dict[str, _Activity] = defaultdict(_Activity)
    _collect_names(ctx, pools, machines)
    _collect_connections(ctx, pools, machines)
    _collect_stratum(ctx, machines)

    for address, activity in machines.items():
        flows = activity.connections
        endpoints = activity.pools | {(flow.dst_ip, flow.dst_port) for flow in flows}
        established = sum(flow.established for flow in flows)
        domains = sorted({domain for name in activity.names if (domain := _pool_domain(name, pools))})
        action = (
            f"{len(activity.pools)} sunucuyla madencilik protokolü (Stratum) konuştu" if activity.pools
            else "havuz sunucusuna web dışı bir porttan bağlantı kurdu" if established
            else "havuz sunucusunun adını kullandı; web dışı porttan kurulmuş bir bağlantı görülmedi"
        )
        findings.append(
            ThreatFinding(
                rule_id="SEC-CRYPTOMINING-001",
                title="Kripto Madenciliği Şüphesi",
                severity=ThreatSeverity.MEDIUM if established or activity.pools else ThreatSeverity.LOW,
                description=(
                    f"{address} bir madencilik havuzuyla ilişkili ({', '.join(domains[:3]) or 'adı bilinmiyor'}): "
                    f"{action}. "
                    "Makinede izinsiz madencilik yazılımı olabilir; bilerek kurulmuş bir program da aynı izi "
                    "bırakır. Adres bir DNS sunucusuysa asıl kaynak onun istemcilerinden biridir."
                ),
                evidence={
                    "pool_domains": domains[:_MAX_SAMPLES],
                    "matched_names": sorted(name[:_MAX_NAME] for name in activity.names)[:_MAX_SAMPLES],
                    "connection_count": len(flows),
                    "established_count": established,
                    "stratum_message_count": activity.stratum_count,
                    "sampled_hosts": sorted({ip for ip, _ in endpoints})[:_MAX_SAMPLES],
                    "sampled_ports": sorted({port for _, port in endpoints})[:_MAX_SAMPLES],
                    "total_bytes": sum(flow.sent_bytes + flow.received_bytes for flow in flows),
                    "first_seen_epoch": activity.first_seen,
                    "last_seen_epoch": activity.last_seen,
                },
                source=address,
                destination=None,
                timestamp=activity.first_seen,
            )
        )

    logger.info("Kripto madenciliği kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
