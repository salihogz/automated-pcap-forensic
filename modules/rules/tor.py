# modules/rules/tor.py
"""Tor kullanımı kuralı: SEC-TOR-001."""
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Final, NamedTuple

import config
from modules.app_layer.reader import TlsHandshake
from modules.app_layer.tls import CertificateInfo
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import ConnectionKey, connection_key, is_external_host
from modules.rules.context import DetectionContext
from modules.rules.dns_names import dns_client, looks_generated

logger = logging.getLogger(__name__)

_MAX_SAMPLES: Final[int] = 10
_MAX_NAME: Final[int] = 64

# Tor her bağlantıda base32 harfleriyle yeni adlar uydurur: istemci `www.<ad>.com`
# ister, aktarıcı konusu `www.<ad>.net`, yayıncısı `www.<ad>.com` olan bir sertifika
# sunar. Bu ikili başka bir programda beklenmez.
_SNI: Final = re.compile(r"www\.([a-z2-7]{4,25})\.com")
_SUBJECT: Final = re.compile(r"www\.[a-z2-7]{8,20}\.net")
_ISSUER: Final = re.compile(r"www\.[a-z2-7]{8,20}\.com")

_CERTIFICATE_TRACE: Final[str] = "Tor biçiminde sertifika"
_ONION_TRACE: Final[str] = ".onion adı için DNS sorgusu"
_SNI_TRACE: Final[str] = "DNS'te sorulmamış rastgele sunucu adı"


class _Link(NamedTuple):
    """Tor izi taşıyan tek bir TLS bağlantısı."""

    time: float
    client: str
    server: str
    port: int
    trace: str
    name: str


@dataclass(slots=True)
class _Activity:
    """Tek bir makinenin Tor izleri."""

    traces: set[str] = field(default_factory=set)
    names: set[str] = field(default_factory=set)
    peers: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    connections: int = 0
    accepted: int = 0
    first_seen: float = float("inf")
    last_seen: float = 0.0

    def add(self, trace: str, name: str, moment: float) -> None:
        self.traces.add(trace)
        self.names.add(name[:_MAX_NAME])
        self.first_seen = min(self.first_seen, moment)
        self.last_seen = max(self.last_seen, moment)


def _is_tor_certificate(certificate: CertificateInfo) -> bool:
    return (
        _SUBJECT.fullmatch(certificate.subject_cn or "") is not None
        and _ISSUER.fullmatch(certificate.issuer_cn or "") is not None
    )


def _has_random_name(ctx: DetectionContext, link: _Link) -> bool:
    """Sertifikası görülmeyen (TLS 1.3) bağlantının adı uydurulmuş mu?

    `www.google.com` da aynı biçimdedir. Ayıran şey, Tor'un adresi DNS'ten değil
    kendi listesinden almasıdır: ne ad sorulmuştur ne de adres bir ada çözülmüştür.
    Kayıtta hiç DNS yoksa bu ayrım yapılamaz; o zaman Tor portu da aranır.
    """
    match = _SNI.fullmatch(link.name)
    if match is None or not looks_generated(match.group(1)):
        return False
    if link.name in ctx.query_domains or ctx.resolved_names.get(link.server):
        return False
    return bool(ctx.resolved_names) or link.port in config.TOR_USUAL_PORTS


def _collect_links(ctx: DetectionContext) -> list[_Link]:
    links: list[_Link] = []
    waiting: dict[ConnectionKey, _Link] = {}
    for packet in ctx.packets:
        app = packet.app
        if not isinstance(app, TlsHandshake) or packet.epoch_time <= 0:
            continue
        if packet.src_ip is None or packet.dst_ip is None or packet.src_port is None or packet.dst_port is None:
            continue
        if app.client_hello is not None:
            name = (app.client_hello.sni or "").lower()
            if _SNI.fullmatch(name):
                waiting[connection_key(packet)] = _Link(
                    packet.epoch_time, packet.src_ip, packet.dst_ip, packet.dst_port, _SNI_TRACE, name
                )
        elif app.certificate is not None:
            # Sertifika görüldüyse hüküm onundur: olağan sertifika sunan site Tor değildir.
            waiting.pop(connection_key(packet), None)
            if _is_tor_certificate(app.certificate):
                links.append(_Link(
                    packet.epoch_time, packet.dst_ip, packet.src_ip, packet.src_port,
                    _CERTIFICATE_TRACE, app.certificate.subject_cn or "",
                ))
    links += [link for link in waiting.values() if _has_random_name(ctx, link)]
    return links


def _add_links(links: list[_Link], machines: dict[str, _Activity]) -> None:
    """Her bağlantıyı izlenen ağdaki uca yazar.

    İçerideki bir Tor aktarıcısına dünyanın her yerinden bağlanılır; her ziyaretçi
    ayrı bulgu olmasın diye bağlantı o zaman aktarıcıya yazılır. İki uç da genel
    adresteyse çok karşı tarafı olan seçilir, eşitlikte istemci.
    """
    clients: dict[str, set[str]] = defaultdict(set)
    servers: dict[str, set[str]] = defaultdict(set)
    for link in links:
        clients[link.server].add(link.client)
        servers[link.client].add(link.server)

    for link in links:
        accepted = is_external_host(link.client) and (
            not is_external_host(link.server) or len(clients[link.server]) > len(servers[link.client])
        )
        activity = machines[link.server if accepted else link.client]
        activity.add(link.trace, link.name, link.time)
        activity.peers.add(link.client if accepted else link.server)
        activity.ports.add(link.port)
        activity.connections += 1
        activity.accepted += accepted


def _add_onion_queries(ctx: DetectionContext, machines: dict[str, _Activity]) -> None:
    """`.onion` adları yalnız Tor içinde çözülür; DNS'e düşmesi bir programın onları açmaya çalıştığını gösterir."""
    # DNS sunucusu istemcinin sorusunu yineler; asıl soran istemcidir.
    resolvers = {packet.src_ip for packet in ctx.packets if packet.dns_is_response}
    for raw_name, packets in ctx.query_domains.items():
        name = raw_name.rstrip(".")
        if not name.endswith(".onion"):
            continue
        for packet in packets:
            client = dns_client(packet)
            if client is not None and client not in resolvers and packet.epoch_time > 0:
                machines[client].add(_ONION_TRACE, name, packet.epoch_time)


def detect_tor(ctx: DetectionContext) -> list[ThreatFinding]:
    """Tor ağını kullanan ya da Tor aktarıcısı çalıştıran makineleri bulur; makine başına tek bulgu.

    Tor kullanmak meşrudur. Sertifika ya da .onion izi LOW, yalnız rastgele görünen
    sunucu adı INFO önemdedir, çünkü o iz tek başına kesin değildir.
    """
    logger.info("Tor kullanımı kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    machines: dict[str, _Activity] = defaultdict(_Activity)
    _add_links(_collect_links(ctx), machines)
    _add_onion_queries(ctx, machines)

    for address, activity in machines.items():
        certain = bool(activity.traces - {_SNI_TRACE})
        role = " Makine gelen bağlantıları da kabul ediyor; bir Tor aktarıcısı olabilir." if activity.accepted else ""
        findings.append(
            ThreatFinding(
                rule_id="SEC-TOR-001",
                title="Tor Kullanımı",
                severity=ThreatSeverity.LOW if certain else ThreatSeverity.INFO,
                description=(
                    f"{address} makinesinde Tor {'izi' if certain else 'kullanımına benzeyen bir iz'} görüldü: "
                    f"{', '.join(sorted(activity.traces))}.{role} Tor gizlilik için kullanılan meşru bir araçtır; "
                    "bazı zararlı yazılımlar da iletişimini onunla gizler. Kurumda kullanımının beklenip "
                    "beklenmediği kontrol edilmelidir."
                ),
                evidence={
                    "tor_traces": sorted(activity.traces),
                    "connection_count": activity.connections,
                    "distinct_host_count": len(activity.peers),
                    "sampled_hosts": sorted(activity.peers)[:_MAX_SAMPLES],
                    "sampled_ports": sorted(activity.ports)[:_MAX_SAMPLES],
                    "usual_tor_ports": sorted(activity.ports & set(config.TOR_USUAL_PORTS)),
                    "matched_names": sorted(activity.names)[:_MAX_SAMPLES],
                    "first_seen_epoch": activity.first_seen,
                    "last_seen_epoch": activity.last_seen,
                },
                source=address,
                destination=None,
                timestamp=activity.first_seen,
            )
        )

    logger.info("Tor kullanımı kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
