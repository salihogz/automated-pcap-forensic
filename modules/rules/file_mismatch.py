# modules/rules/file_mismatch.py
"""Zararsız bir dosya gibi tanıtılan program: SEC-FILE-MISMATCH-001."""
import logging
from collections import defaultdict
from typing import Final

from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host
from modules.rules.context import DetectionContext
from modules.rules.http_common import HttpExchange, executable_kind, file_extension, file_name, media_type

logger = logging.getLogger(__name__)

# Bir programın bu türlerde sunulmasının olağan bir açıklaması yok.
_HARMLESS_PREFIXES: Final[tuple[str, ...]] = ("image/", "audio/", "video/", "font/")
_HARMLESS_TYPES: Final[frozenset[str]] = frozenset({
    "application/pdf", "application/json", "application/javascript", "application/xml", "text/css", "text/javascript",
})
# Ayarı eksik sunucular türünü bilmedikleri HER dosyayı böyle gönderir; tek başına zayıf işarettir.
_DEFAULT_TYPES: Final[frozenset[str]] = frozenset({"text/plain", "text/html"})
_HARMLESS_EXTENSIONS: Final[frozenset[str]] = frozenset({
    "jpg", "jpeg", "png", "gif", "bmp", "ico", "svg", "webp", "mp3", "mp4", "avi", "woff", "woff2", "ttf",
    "txt", "log", "csv", "css", "js", "json", "xml", "htm", "html", "pdf",
})
# Adı program olduğunu zaten söylüyorsa sunucunun yanlış türü aldatma değil, ayar eksikliğidir.
_EXECUTABLE_EXTENSIONS: Final[frozenset[str]] = frozenset({
    "exe", "dll", "scr", "sys", "com", "cpl", "ocx", "msi", "bin", "run", "so", "elf", "o", "ko", "dylib",
})


def _judge(exchange: HttpExchange) -> tuple[ThreatSeverity, str, str] | None:
    """(önem, gerçek tür, beyan edilen tür); tehlikeli bir uyumsuzluk yoksa None."""
    response = exchange.response
    if response is None or response.status not in (200, 206):
        return None
    kind = executable_kind(response.body_magic)
    if kind is None:
        return None
    # Yeniden iletilen yanıt SONRAKİ isteğe eşlenmiş olabilir: setup.exe'nin ikinci kopyası
    # logo.png isteğinin yanıtı sanılırdı. O durumda adres kanıt sayılmaz.
    extension = file_extension(file_name(exchange, trust_request=not exchange.repeated_response))
    declared = media_type(response)
    if declared.startswith(_HARMLESS_PREFIXES) or declared in _HARMLESS_TYPES:
        return ThreatSeverity.HIGH, kind, declared
    if extension in _HARMLESS_EXTENSIONS:
        return ThreatSeverity.HIGH, kind, f".{extension}"
    if declared in _DEFAULT_TYPES and extension not in _EXECUTABLE_EXTENSIONS:
        return ThreatSeverity.MEDIUM, kind, declared
    return None


def detect_file_mismatch(ctx: DetectionContext) -> list[ThreatFinding]:
    """Resim, metin ya da belge diye tanıtılıp program olarak gelen dosyaları bulur.

    Yalnız TEHLİKELİ yön aranır. Tersi (program denip resim gelmesi) ve zararsızlar arası
    karışıklık (png denip jpeg gelmesi) web'de sıradan bir ayar hatasıdır.

    İmza görülmediyse bulgu yoktur: iddia, dosyanın gerçekte ne olduğuna dayanır.
    """
    logger.info("Sahte dosya türü kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    groups: dict[tuple[str, str | None, ThreatSeverity], list[tuple[HttpExchange, str, str]]] = defaultdict(list)
    for exchange in ctx.http_exchanges:
        if (verdict := _judge(exchange)) is None:
            continue
        severity, kind, declared = verdict
        client = exchange.client_ip
        # Ele geçirilmiş kendi sunucumuzdan indiren her ziyaretçi ayrı bulgu olmasın.
        if is_external_host(client) and not is_external_host(exchange.server_ip):
            client = None
        groups[exchange.server_ip, client, severity].append((exchange, kind, declared))

    for (server_ip, client_ip, severity), matches in groups.items():
        clients = {exchange.client_ip for exchange, _, _ in matches}
        kinds = sorted({kind for _, kind, _ in matches})
        declared_types = sorted({declared for _, _, declared in matches})
        names = sorted({
            name for exchange, _, _ in matches
            if (name := file_name(exchange, trust_request=not exchange.repeated_response))
        })
        who = f"{client_ip} adresine" if client_ip else f"{len(clients)} farklı dış adrese"
        findings.append(
            ThreatFinding(
                rule_id="SEC-FILE-MISMATCH-001",
                title="Türü Gizlenmiş Çalıştırılabilir Dosya",
                severity=severity,
                description=(
                    f"{server_ip} sunucusu {who} {', '.join(declared_types[:5])} olarak tanıttığı {len(matches)} "
                    f"yanıtta program gönderdi. Gerçek tür: {', '.join(kinds)}. Zararlı yazılımlar denetimden "
                    "kaçmak için böyle gizlenir; yanlış ayarlanmış bir sunucu da aynı izi bırakabilir."
                ),
                evidence={
                    "download_count": len(matches),
                    "file_kinds": kinds,
                    "declared_types": declared_types[:10],
                    "sampled_file_names": [name[:120] for name in names[:10]],
                    "distinct_host_count": len(clients),
                    "sampled_ports": sorted({exchange.server_port for exchange, _, _ in matches})[:10],
                    "first_seen_epoch": matches[0][0].epoch_time,
                    "last_seen_epoch": matches[-1][0].epoch_time,
                },
                source=server_ip,
                destination=client_ip,
                timestamp=matches[0][0].epoch_time,
            )
        )

    logger.info("Sahte dosya türü kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
