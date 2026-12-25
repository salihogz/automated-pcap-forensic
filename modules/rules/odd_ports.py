# modules/rules/odd_ports.py
"""Alışılmadık portta web protokolü kuralı: SEC-ODD-PORT-001."""
import logging
from collections import defaultdict
from typing import Final, NamedTuple

import config
from modules.app_layer.http import HttpMessage
from modules.app_layer.reader import TlsHandshake
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host, share_network
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)

_MAX_SAMPLES: Final[int] = 10
# Bu sınırın altındaki portlar belirli hizmetlere ayrılmıştır (IANA sistem portları).
_SYSTEM_PORT_LIMIT: Final[int] = 1024
_FTP_CONTROL_PORTS: Final[frozenset[int]] = frozenset({21, 990})


class _Hit(NamedTuple):
    """Alışılmadık portta görülen tek bir HTTP ya da TLS mesajı."""

    time: float
    client: str
    server: str
    port: int
    protocol: str
    from_server: bool


def _read_hit(packet: PacketInfo, http_ports: frozenset[int], tls_ports: frozenset[int]) -> _Hit | None:
    app = packet.app
    if isinstance(app, HttpMessage):
        protocol, usual_ports, from_server = "HTTP", http_ports, app.is_response
    elif isinstance(app, TlsHandshake):
        protocol, usual_ports, from_server = "TLS", tls_ports, app.client_hello is None
    else:
        return None
    # İstemci ile sunucu mesajın türünden bellidir; SYN'in görülmesi gerekmez.
    server, port, client = (
        (packet.src_ip, packet.src_port, packet.dst_ip) if from_server
        else (packet.dst_ip, packet.dst_port, packet.src_ip)
    )
    if port is None or port in usual_ports or packet.epoch_time <= 0 or server is None or client is None:
        return None
    return _Hit(packet.epoch_time, client, server, port, protocol, from_server)


def _collect_hits(ctx: DetectionContext) -> list[_Hit]:
    http_ports, tls_ports = frozenset(config.ODD_PORT_USUAL_HTTP_PORTS), frozenset(config.ODD_PORT_USUAL_TLS_PORTS)
    # İç ağda her yönetim arayüzü kendi portunu seçer; yalnız dış sunucular anlamlıdır.
    hits = [
        hit for packet in ctx.app_packets
        if (hit := _read_hit(packet, http_ports, tls_ports)) is not None and is_external_host(hit.server)
    ]
    if not hits:
        return hits
    neighbours = {pair for pair in {(hit.client, hit.server) for hit in hits} if share_network(*pair)}
    # Şifreli FTP, dosyayı sunucunun rastgele seçtiği yüksek bir porttan TLS ile taşır.
    ftp_pairs = {(flow.src_ip, flow.dst_ip) for flow in ctx.flows if flow.dst_port in _FTP_CONTROL_PORTS}
    return [
        hit for hit in hits
        if (hit.client, hit.server) not in neighbours
        and not (hit.protocol == "TLS" and (hit.client, hit.server) in ftp_pairs)
    ]


def _group_hits(hits: list[_Hit]) -> dict[tuple[bool, str], list[_Hit]]:
    """(sunucu mu, adres) -> mesajlar.

    İç istemci her zaman kendi adına yazılır. İki uç da genel adresteyse hangisinin
    izlenen ağda olduğu bilinmez; çok istemcili uç bir hizmettir ve tek bulguda
    toplanır, yoksa her ziyaretçisi ayrı bir bulgu olurdu.
    """
    clients: dict[str, set[str]] = defaultdict(set)
    servers: dict[str, set[str]] = defaultdict(set)
    for hit in hits:
        clients[hit.server].add(hit.client)
        servers[hit.client].add(hit.server)

    groups: dict[tuple[bool, str], list[_Hit]] = defaultdict(list)
    for hit in hits:
        by_server = is_external_host(hit.client) and len(clients[hit.server]) > len(servers[hit.client])
        groups[by_server, hit.server if by_server else hit.client].append(hit)
    return groups


def detect_odd_port(ctx: DetectionContext) -> list[ThreatFinding]:
    """Dış bir sunucuyla alışılmadık portta yapılan HTTP ya da TLS konuşmasını bulur.

    Zararlı yazılım, port denetimini aşmak için web protokolünü başka portta konuşur.
    Oyunlar, medya sunucuları ve dosya paylaşımı da bunu yapar; önem bu yüzden INFO'dur.
    Başka bir hizmete ayrılmış portun (1024 altı) kullanılması daha az olağandır: LOW.
    """
    logger.info("Alışılmadık port kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    for (by_server, address), hits in _group_hits(_collect_hits(ctx)).items():
        peers = {hit.client if by_server else hit.server for hit in hits}
        ports = sorted({hit.port for hit in hits})
        protocols = sorted({hit.protocol for hit in hits})
        first_seen = min(hit.time for hit in hits)
        subject = (
            f"{address} sunucusu {len(peers)} farklı istemciyle" if by_server
            else f"{address} makinesi {len(peers)} farklı dış sunucuyla"
        )
        findings.append(
            ThreatFinding(
                rule_id="SEC-ODD-PORT-001",
                title="Alışılmadık Portta Web Trafiği",
                severity=ThreatSeverity.LOW if ports[0] < _SYSTEM_PORT_LIMIT else ThreatSeverity.INFO,
                description=(
                    f"{subject} {' ve '.join(protocols)} protokolünü alışılmadık portta konuştu "
                    f"(port {', '.join(map(str, ports[:5]))}). Zararlı yazılım port denetimini aşmak için bunu "
                    "yapabilir; oyun, medya ve dosya paylaşım programlarında ise olağandır. Karşı adresin "
                    "tanınıp tanınmadığı kontrol edilmelidir."
                ),
                evidence={
                    "app_protocols": protocols,
                    "sampled_ports": ports[:_MAX_SAMPLES],
                    "distinct_port_count": len(ports),
                    "distinct_host_count": len(peers),
                    "message_count": len(hits),
                    "answered_host_count": len({
                        hit.client if by_server else hit.server for hit in hits if hit.from_server
                    }),
                    "sampled_servers": sorted(
                        {f"{hit.server} port {hit.port} ({hit.protocol})" for hit in hits}
                    )[:_MAX_SAMPLES],
                    "first_seen_epoch": first_seen,
                    "last_seen_epoch": max(hit.time for hit in hits),
                },
                source=address,
                destination=next(iter(peers)) if len(peers) == 1 else None,
                timestamp=first_seen,
            )
        )

    logger.info("Alışılmadık port kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
