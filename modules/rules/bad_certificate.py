# modules/rules/bad_certificate.py
"""Sorunlu sunucu sertifikası kuralı: SEC-BAD-CERT-001."""
import logging
from collections import defaultdict
from datetime import UTC, datetime
from typing import Final, NamedTuple

import config
from modules.app_layer.reader import TlsHandshake
from modules.app_layer.tls import CertificateInfo
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host, share_network
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)

_MAX_SAMPLES: Final[int] = 10
_MAX_NAME: Final[int] = 64
_EARLIEST_PLAUSIBLE_TIME: Final[int] = 946_684_800  # 2000-01-01


class _Hit(NamedTuple):
    """Sorunlu sertifika sunulan tek bir el sıkışma."""

    time: float
    client: str
    server: str
    port: int
    certificate: CertificateInfo
    problems: tuple[str, ...]
    external: bool


def _day(moment: int) -> str:
    return datetime.fromtimestamp(moment, tz=UTC).strftime("%Y-%m-%d")


def _date_problems(certificate: CertificateInfo, seen_at: float) -> list[str]:
    """Geçerlilik süresi PAKETİN zamanına göre denetlenir.

    Bugünün saatine bakılsaydı eski bir delil dosyasındaki her sertifika
    süresi dolmuş görünür, aynı kayıt her yıl başka sonuç verirdi.
    """
    # Göreli zamanlı kayıtta (1970'ten sayan) her sertifika "henüz başlamamış" görünürdü.
    if seen_at < _EARLIEST_PLAUSIBLE_TIME:
        return []
    tolerance = config.BAD_CERT_CLOCK_TOLERANCE_SECONDS
    if certificate.not_after is not None and seen_at > certificate.not_after + tolerance:
        return [f"süresi {_day(certificate.not_after)} günü dolmuş"]
    if certificate.not_before is not None and seen_at < certificate.not_before - tolerance:
        return [f"geçerliliği {_day(certificate.not_before)} günü başlıyor"]
    return []


def _collect_hits(ctx: DetectionContext) -> list[_Hit]:
    hits: list[_Hit] = []
    for packet in ctx.app_packets:
        app = packet.app
        if not isinstance(app, TlsHandshake) or app.certificate is None:
            continue
        if packet.epoch_time <= 0 or packet.src_ip is None or packet.dst_ip is None or packet.src_port is None:
            continue
        certificate = app.certificate
        problems = _date_problems(certificate, packet.epoch_time)
        if not problems and not certificate.self_signed:
            continue
        # Kurum ağları içeride de genel adres kullanabilir; komşu makine dışarıda sayılmaz.
        external = is_external_host(packet.src_ip) and not share_network(packet.src_ip, packet.dst_ip)
        # Yazıcı, yönlendirici ve iç sunucu arayüzleri fabrikadan kendi imzasıyla gelir.
        if certificate.self_signed and external:
            problems.append("kendinden imzalı")
        if problems:
            hits.append(_Hit(
                packet.epoch_time, packet.dst_ip, packet.src_ip, packet.src_port, certificate,
                tuple(problems), external,
            ))
    return hits


def _group_hits(hits: list[_Hit]) -> dict[tuple[bool, str], list[_Hit]]:
    """(istemci mi, adres) -> el sıkışmalar; her çift, daha çok karşı tarafı olan uca yazılır.

    Böylece yüzlerce sunucuyu tarayan tek makine de, yüzlerce istemcisi olan
    tek sunucu da bir bulgu üretir. Eşitlikte sertifikanın sahibi seçilir.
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


def _describe(hit: _Hit) -> str:
    subject = (hit.certificate.subject_cn or "adsız")[:_MAX_NAME]
    issuer = (hit.certificate.issuer_cn or "adsız")[:_MAX_NAME]
    return f"{hit.server} port {hit.port}: {subject} (yayıncı: {issuer}) - {', '.join(hit.problems)}"


def detect_bad_certificate(ctx: DetectionContext) -> list[ThreatFinding]:
    """Süresi geçmiş, henüz başlamamış ya da kendinden imzalı sunucu sertifikalarını bulur.

    Zararlı yazılım sunucuları çoğu zaman böyle sertifika kullanır, ama bakımsız
    siteler ve cihazlar da kullanır. Önem bu yüzden dış sunucuda LOW, iç sunucuda
    INFO'dur. TLS 1.3'te sertifika şifrelidir ve görülemez.
    """
    logger.info("Sorunlu sertifika kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    for (by_client, address), hits in _group_hits(_collect_hits(ctx)).items():
        peers = {hit.server if by_client else hit.client for hit in hits}
        first_seen = min(hit.time for hit in hits)
        subject = (
            f"{address} istemcisinin bağlandığı {len(peers)} farklı sunucu, bu istemciye" if by_client
            else f"{address} sunucusu {len(peers)} farklı istemciye"
        )
        findings.append(
            ThreatFinding(
                rule_id="SEC-BAD-CERT-001",
                title="Sorunlu Sunucu Sertifikası",
                severity=ThreatSeverity.LOW if any(hit.external for hit in hits) else ThreatSeverity.INFO,
                description=(
                    f"{subject} güvenilir sayılmayan bir sertifika sundu. Bakımsız site ve cihazlarda sık "
                    "görülür; tanınmayan bir dış sunucuda ise zararlı yazılım iletişimi ya da araya girme "
                    "belirtisi olabilir. Süre, kaydın kendi zamanına göre denetlendi; imza doğrulanmadı."
                ),
                evidence={
                    "connection_count": len(hits),
                    "distinct_host_count": len(peers),
                    "invalid_date_count": sum(bool(_date_problems(hit.certificate, hit.time)) for hit in hits),
                    "self_signed_count": sum(hit.certificate.self_signed for hit in hits),
                    "sampled_certificates": sorted({_describe(hit) for hit in hits})[:_MAX_SAMPLES],
                    "first_seen_epoch": first_seen,
                    "last_seen_epoch": max(hit.time for hit in hits),
                },
                source=address,
                destination=next(iter(peers)) if len(peers) == 1 else None,
                timestamp=first_seen,
            )
        )

    logger.info("Sorunlu sertifika kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
