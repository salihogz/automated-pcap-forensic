# modules/rules/old_tls.py
"""Eski TLS sürümü kuralı: SEC-OLD-TLS-001."""
import logging
from collections import defaultdict
from typing import Final, NamedTuple

import config
from modules.app_layer.reader import TlsHandshake
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import ConnectionKey, connection_key
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)

_MAX_SAMPLES: Final[int] = 10


class _Hit(NamedTuple):
    """Eski sürümle anlaşılmış tek bir el sıkışma."""

    time: float
    client: str
    server: str
    port: int
    version: str
    # İstemci de daha yenisini önermedi: eski kalan yalnız sunucu değildir.
    old_client: bool


def _collect_hits(ctx: DetectionContext) -> list[_Hit]:
    hits: list[_Hit] = []
    offers: dict[ConnectionKey, str] = {}
    minimum = config.OLD_TLS_MIN_ACCEPTED_VERSION
    for packet in ctx.app_packets:
        app = packet.app
        if not isinstance(app, TlsHandshake):
            continue
        if app.client_hello is not None:
            offers[connection_key(packet)] = app.client_hello.version
            continue
        if app.server_hello is None:
            continue
        # Teklif bir kez kullanılıp silinir: aynı portlar yeniden kullanıldığında
        # ClientHello kaçırılmışsa eski bağlantının teklifi yenisine yazılmasın.
        offered = offers.pop(connection_key(packet), None)
        version = app.server_hello.negotiated_version
        # Sürüm adları alfabetik sıralandığında sürüm sırasını verir (app_layer/tls.py).
        if (
            version >= minimum or packet.epoch_time <= 0
            or packet.src_ip is None or packet.dst_ip is None or packet.src_port is None
        ):
            continue
        # ServerHello'yu yalnız sunucu gönderir; yön için SYN'in görülmesi gerekmez.
        hits.append(_Hit(
            packet.epoch_time, packet.dst_ip, packet.src_ip, packet.src_port, version,
            offered is not None and offered < minimum,
        ))
    return hits


def _group_hits(hits: list[_Hit]) -> dict[tuple[bool, str], list[_Hit]]:
    """(istemci mi, adres) -> el sıkışmalar.

    Her çift, daha çok karşı tarafı olan uca yazılır. Yalnız sunucuya göre
    gruplansa eski bir tarayıcının gezdiği yüzlerce site yüzlerce bulgu üretirdi;
    yalnız istemciye göre gruplansa eski bir sunucunun her ziyaretçisi.
    Eşitlikte sunucu seçilir, çünkü sürüme o karar verir.
    """
    clients: dict[str, set[str]] = defaultdict(set)
    servers: dict[str, set[str]] = defaultdict(set)
    for hit in hits:
        clients[hit.server].add(hit.client)
        servers[hit.client].add(hit.server)

    groups: dict[tuple[bool, str], list[_Hit]] = defaultdict(list)
    for hit in hits:
        by_client = len(servers[hit.client]) > len(clients[hit.server])
        groups[by_client, hit.client if by_client else hit.server].append(hit)
    return groups


def detect_old_tls(ctx: DetectionContext) -> list[ThreatFinding]:
    """Sunucunun SSL 3.0, TLS 1.0 ya da TLS 1.1 seçtiği bağlantıları bulur.

    Bu bir saldırı değil, yapılandırma eksiğidir; önem bu yüzden INFO'dur.
    İstemcinin önerisi değil sunucunun SEÇTİĞİ sürüm okunur: eski sürümü yalnızca
    listede tutan istemci onu kullanmamış olabilir.
    """
    logger.info("Eski TLS sürümü kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    for (by_client, address), hits in _group_hits(_collect_hits(ctx)).items():
        peers = {hit.server if by_client else hit.client for hit in hits}
        versions = sorted({hit.version for hit in hits})
        first_seen = min(hit.time for hit in hits)
        subject = (
            f"{address} istemcisi {len(peers)} farklı sunucuyla" if by_client
            else f"{address} sunucusu {len(peers)} farklı istemciyle"
        )
        findings.append(
            ThreatFinding(
                rule_id="SEC-OLD-TLS-001",
                title="Eski TLS Sürümü Kullanımı",
                severity=ThreatSeverity.INFO,
                description=(
                    f"{subject} artık önerilmeyen bir sürümle şifreli bağlantı kurdu: {', '.join(versions)}. "
                    "Bu tek başına saldırı belirtisi değildir; eski cihaz ve programlarda görülür. "
                    f"Mümkünse {config.OLD_TLS_MIN_ACCEPTED_VERSION} ya da üstüne geçilmelidir."
                ),
                evidence={
                    "tls_versions": versions,
                    "connection_count": len(hits),
                    "distinct_host_count": len(peers),
                    "old_client_connection_count": sum(hit.old_client for hit in hits),
                    "sampled_servers": sorted(
                        {f"{hit.server} port {hit.port} ({hit.version})" for hit in hits}
                    )[:_MAX_SAMPLES],
                    "first_seen_epoch": first_seen,
                    "last_seen_epoch": max(hit.time for hit in hits),
                },
                source=address,
                destination=next(iter(peers)) if len(peers) == 1 else None,
                timestamp=first_seen,
            )
        )

    logger.info("Eski TLS sürümü kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
