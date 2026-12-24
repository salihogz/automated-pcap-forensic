# modules/rules/remote_tools.py
"""Uzaktan yönetim programı kuralı: SEC-REMOTE-TOOL-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Final

import config
from modules.app_layer.reader import TlsHandshake
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.dns_names import dns_client
from modules.rules.flows import Flow

logger = logging.getLogger(__name__)

_MAX_SAMPLES: Final[int] = 10
_MAX_NAME: Final[int] = 100
# Listedeki en uzun ad beş etikettir; saldırganın yüzlerce etiketli adı baştan sona denenmez.
_MAX_LABELS: Final[int] = 5

_TOOL_NAMES: Final[dict[str, str]] = {
    "anydesk.com": "AnyDesk", "teamviewer.com": "TeamViewer", "rustdesk.com": "RustDesk",
    "screenconnect.com": "ScreenConnect", "splashtop.com": "Splashtop", "logmein.com": "LogMeIn",
    "dwservice.net": "DWService", "ultraviewer.net": "UltraViewer", "supremocontrol.com": "Supremo",
    "remotedesktop-pa.googleapis.com": "Chrome Uzaktan Masaüstü",
    "remoteassistance.support.services.microsoft.com": "Windows Hızlı Yardım",
}
# Ürünün tanıtım ve indirme sayfaları. Siteyi gezen kişi programı kullanıyor sayılmaz.
_WEBSITE_LABELS: Final[frozenset[str]] = frozenset({
    "", "www", "blog", "community", "docs", "download", "forum", "get", "help", "support",
})


@dataclass(slots=True)
class _Activity:
    """Tek bir makinenin uzaktan yönetim izleri."""

    names: set[str] = field(default_factory=set)
    tls_connections: int = 0
    connections: list[Flow] = field(default_factory=list)
    first_seen: float = float("inf")
    last_seen: float = 0.0

    def add(self, name: str, moment: float) -> None:
        self.names.add(name)
        self.seen(moment)

    def seen(self, moment: float) -> None:
        self.first_seen = min(self.first_seen, moment)
        self.last_seen = max(self.last_seen, moment)


def _tool_domain(name: str, domains: frozenset[str]) -> str | None:
    """Adın ait olduğu program alan adı; tanıtım sitesi ise None.

    Etiket sınırında karşılaştırılır: "notanydesk.com" ve "anydesk.com.ornek.net"
    eşleşmez. Listedeki alan adı zaten bir alt adsa (remotedesktop-pa...) kendisi
    de sayılır, çünkü orada tanıtım sitesi yoktur.
    """
    labels = name.split(".")
    for start in range(max(0, len(labels) - _MAX_LABELS), len(labels) - 1):
        domain = ".".join(labels[start:])
        if domain in domains:
            is_website = domain.count(".") == 1 and ".".join(labels[:start]) in _WEBSITE_LABELS
            return None if is_website else domain
    return None


def _collect_names(ctx: DetectionContext, domains: frozenset[str], machines: dict[str, _Activity]) -> None:
    """Program sunucusunun adını soran ya da o adla TLS bağlantısı açan makineler."""
    # Kurumun DNS sunucusu istemcinin sorusunu kendi adına yineler; asıl soran istemcidir.
    resolvers = {packet.src_ip for packet in ctx.packets if packet.dns_is_response}
    for raw_name, packets in ctx.query_domains.items():
        name = raw_name.rstrip(".")
        if _tool_domain(name, domains) is None:
            continue
        for packet in packets:
            client = dns_client(packet)
            if client is not None and client not in resolvers and packet.epoch_time > 0:
                machines[client].add(name, packet.epoch_time)

    for packet in ctx.packets:
        app = packet.app
        if not isinstance(app, TlsHandshake) or app.client_hello is None or not app.client_hello.sni:
            continue
        name = app.client_hello.sni.lower().rstrip(".")
        # ClientHello'yu yalnız istemci gönderir; yön için SYN'in görülmesi gerekmez.
        if packet.src_ip is not None and packet.epoch_time > 0 and _tool_domain(name, domains) is not None:
            machines[packet.src_ip].add(name, packet.epoch_time)
            machines[packet.src_ip].tls_connections += 1


def _collect_connections(ctx: DetectionContext, domains: frozenset[str], machines: dict[str, _Activity]) -> None:
    """Adı kullanan makinenin, o adın çözüldüğü adrese kurduğu TCP bağlantıları.

    Yalnız adı kendisi kullanmış makineye bakılır: aynı adreste başka siteler de
    duruyor olabilir ve oraya giden herkes bu programı kullanıyor sayılmamalıdır.
    """
    if not machines:
        return
    addresses = {
        ip: matched for ip, names in ctx.resolved_names.items()
        if (matched := {name for name in names if _tool_domain(name, domains) is not None})
    }
    for flow in ctx.flows:
        if flow.established and flow.dst_ip in addresses and flow.src_ip in machines:
            activity = machines[flow.src_ip]
            if activity.names & addresses[flow.dst_ip]:
                activity.connections.append(flow)
                activity.seen(flow.first_seen)


def detect_remote_tool(ctx: DetectionContext) -> list[ThreatFinding]:
    """Uzaktan yönetim programı kullanan makineleri bulur; makine başına tek bulgu.

    Bu programlar meşrudur. Dolandırıcılar ve fidye yazılımı grupları da aynı
    programları kurdurduğu için, beklenmeyen bir makinede görülmesi önemlidir.
    Bağlantı görüldüyse LOW, yalnız ad sorulduysa INFO.
    """
    logger.info("Uzaktan yönetim programı kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    domains = frozenset(config.REMOTE_TOOL_DOMAINS)
    machines: dict[str, _Activity] = defaultdict(_Activity)
    _collect_names(ctx, domains, machines)
    _collect_connections(ctx, domains, machines)

    for address, activity in machines.items():
        connected = bool(activity.tls_connections or activity.connections)
        matched = {domain for name in activity.names if (domain := _tool_domain(name, domains))}
        tools = sorted({_TOOL_NAMES.get(domain, domain) for domain in matched})
        action = "sunucularına bağlandı" if connected else "sunucularının adını sordu; bağlantı görülmedi"
        findings.append(
            ThreatFinding(
                rule_id="SEC-REMOTE-TOOL-001",
                title="Uzaktan Yönetim Programı",
                severity=ThreatSeverity.LOW if connected else ThreatSeverity.INFO,
                description=(
                    f"{address} makinesi uzaktan yönetim programı {action}: {', '.join(tools[:5])}. "
                    "Bu programlar destek için olağan biçimde kullanılır; oturum açılıp açılmadığı ağ "
                    "kaydından anlaşılamaz. Makinede kurulu olması beklenmiyorsa kimin kurduğu kontrol "
                    "edilmelidir."
                ),
                evidence={
                    "remote_tools": tools[:_MAX_SAMPLES],
                    "matched_names": sorted(name[:_MAX_NAME] for name in activity.names)[:_MAX_SAMPLES],
                    "tls_connection_count": activity.tls_connections,
                    "established_count": len(activity.connections),
                    "sampled_hosts": sorted({flow.dst_ip for flow in activity.connections})[:_MAX_SAMPLES],
                    "sampled_ports": sorted({flow.dst_port for flow in activity.connections})[:_MAX_SAMPLES],
                    "total_bytes": sum(flow.sent_bytes + flow.received_bytes for flow in activity.connections),
                    "first_seen_epoch": activity.first_seen,
                    "last_seen_epoch": activity.last_seen,
                },
                source=address,
                destination=None,
                timestamp=activity.first_seen,
            )
        )

    logger.info("Uzaktan yönetim programı kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
