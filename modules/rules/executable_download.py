# modules/rules/executable_download.py
"""Şifresiz HTTP ile çalıştırılabilir dosya indirme: SEC-EXE-DOWNLOAD-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Final

import config
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host
from modules.rules.context import DetectionContext
from modules.rules.http_common import HttpExchange, executable_kind, file_extension, file_name, media_type

logger = logging.getLogger(__name__)

_EXECUTABLE_TYPES: Final[frozenset[str]] = frozenset({
    "application/x-msdownload", "application/x-msdos-program", "application/x-dosexec",
    "application/vnd.microsoft.portable-executable", "application/x-executable", "application/x-elf",
    "application/x-mach-binary",
})
_EXECUTABLE_EXTENSIONS: Final[frozenset[str]] = frozenset({"exe", "dll", "scr", "sys", "elf"})
_DECLARED_ONLY: Final[str] = "imza görülmedi (sunucunun beyanı)"


@dataclass(frozen=True, slots=True)
class _Download:
    exchange: HttpExchange
    name: str
    kind: str


def _read_kind(exchange: HttpExchange, name: str) -> str | None:
    """İnen dosyanın türü; çalıştırılabilir değilse None."""
    response = exchange.response
    if response.body_magic:
        return executable_kind(response.body_magic)
    # Başlık ile gövdeyi ayrı pakette gönderen sunucularda (ör. Python http.server) imza
    # görülemez. Bu indirmeler tamamen gizli kalmasın diye beyana bakılır.
    if response.content_length == 0 or (exchange.request is not None and exchange.request.method == "HEAD"):
        return None
    declared = media_type(response)
    if declared in _EXECUTABLE_TYPES or (
        declared == "application/octet-stream" and file_extension(name) in _EXECUTABLE_EXTENSIONS
    ):
        return _DECLARED_ONLY
    return None


def _is_known_name(name: str) -> bool:
    # Cloudflare, müşterinin adını kendi adına ekler: "x.com.cdn.cloudflare.net".
    name = name.lower().rstrip(".").removesuffix(".cdn.cloudflare.net")
    return any(name == known or name.endswith(f".{known}") for known in config.EXE_DOWNLOAD_KNOWN_SOURCES)


def _severity(ctx: DetectionContext, download: _Download) -> ThreatSeverity:
    exchange = download.exchange
    names = ctx.resolved_names.get(exchange.server_ip)
    if names:
        # Bir CDN adresini binlerce site paylaşır; tek tanınmayan ad asıl kaynak olabilir.
        if all(map(_is_known_name, names)):
            return ThreatSeverity.INFO
    else:
        host = (exchange.request.host if exchange.request else None) or ""
        # Host istemcinin beyanıdır, zararlı yazılım onu sahteleyebilir: DNS görülmediyse
        # önemi düşürür ama bulguyu INFO'ya indirmeye yetmez.
        if _is_known_name(host.partition(":")[0]):
            return ThreatSeverity.LOW
    # İç sunucudan kurulum dağıtımı olağandır; imzası görülmeyen dosya ise zayıf kanıttır.
    if not is_external_host(exchange.server_ip) or download.kind == _DECLARED_ONLY:
        return ThreatSeverity.LOW
    return ThreatSeverity.MEDIUM


def detect_executable_download(ctx: DetectionContext) -> list[ThreatFinding]:
    """Şifresiz HTTP yanıtında gelen Windows, Linux ya da macOS programlarını bulur.

    Dosyanın zararlı olduğu bilinemez; önem en çok MEDIUM'dur. Program şifresiz geldiği
    için yolda değiştirilmiş olması da mümkündür. Türü gizlenmiş dosya ayrıca
    SEC-FILE-MISMATCH-001'in konusudur.
    """
    logger.info("Çalıştırılabilir dosya indirme kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    groups: dict[tuple[str, str | None, ThreatSeverity], list[_Download]] = defaultdict(list)
    for exchange in ctx.http_exchanges:
        response = exchange.response
        # 206: parça parça indirme; imza yalnız ilk parçada görülür.
        if response is None or response.status not in (200, 206) or exchange.repeated_response:
            continue
        name = file_name(exchange)
        kind = _read_kind(exchange, name)
        if kind is None:
            continue
        download = _Download(exchange, name, kind)
        client = exchange.client_ip
        # Kendi indirme sunucumuzdan dosya alan her ziyaretçi ayrı bulgu olmasın.
        if is_external_host(client) and not is_external_host(exchange.server_ip):
            client = None
        groups[exchange.server_ip, client, _severity(ctx, download)].append(download)

    for (server_ip, client_ip, severity), downloads in groups.items():
        exchanges = [download.exchange for download in downloads]
        clients = {exchange.client_ip for exchange in exchanges}
        kinds = sorted({download.kind for download in downloads})
        names = sorted({download.name for download in downloads if download.name})
        hosts = sorted({exchange.request.host for exchange in exchanges if exchange.request and exchange.request.host})
        who = f"{client_ip} adresi" if client_ip else f"{len(clients)} farklı dış adres"
        findings.append(
            ThreatFinding(
                rule_id="SEC-EXE-DOWNLOAD-001",
                title="Çalıştırılabilir Dosya İndirme",
                severity=severity,
                description=(
                    f"{who}, {server_ip} sunucusundan şifresiz HTTP ile {len(downloads)} çalıştırılabilir dosya "
                    f"yanıtı aldı. Tür: {', '.join(kinds)}. Dosyanın zararlı olup olmadığı bu kayıttan "
                    "anlaşılamaz; güncelleme ve kurulum programları da böyle iner."
                ),
                evidence={
                    "download_count": len(downloads),
                    "file_kinds": kinds,
                    "sampled_file_names": [name[:120] for name in names[:10]],
                    "requested_hosts": [host[:120] for host in hosts[:10]],
                    "distinct_host_count": len(clients),
                    "sampled_ports": sorted({exchange.server_port for exchange in exchanges})[:10],
                    "largest_reply_bytes": max(exchange.response.content_length or 0 for exchange in exchanges),
                    "first_seen_epoch": exchanges[0].epoch_time,
                    "last_seen_epoch": exchanges[-1].epoch_time,
                },
                source=server_ip,
                destination=client_ip,
                timestamp=exchanges[0].epoch_time,
            )
        )

    logger.info("Çalıştırılabilir dosya indirme kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
