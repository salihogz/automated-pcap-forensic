# modules/rules/cleartext_credentials.py
"""Şifresiz HTTP ile gönderilen giriş bilgisi: SEC-CLEARTEXT-CRED-001."""
import logging
import re
from collections import defaultdict
from typing import Final

from modules.app_layer.http import HttpMessage
from modules.app_layer.http_streams import split_messages
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.http_common import has_password_field

logger = logging.getLogger(__name__)

# Adreste tek başına `Pwd=` ölçüm betiklerinde sabit bir değer olabiliyor; yanında
# kullanıcı alanı yoksa giriş bilgisi olduğu kesin değildir. `uid` sayılmaz: aynı betikler
# ziyaretçi numarasını o adla gönderir (n23).
_USER_FIELD: Final = re.compile(
    r"[?&][^=&]{0,20}(?:user|login|mail|kullan|account|uname)[^=&]{0,20}=", re.IGNORECASE
)
# Zararlı yazılım ya da tarayıcı yüzlerce sunucuya başlık gönderebilir; her sunucu ayrı bulgu olmasın.
_MERGE_SERVER_COUNT: Final[int] = 10
_MASK: Final[str] = "***"
_IN_ADDRESS: Final[str] = "adresteki parola alanı"
_IN_LONE_ADDRESS: Final[str] = "adresteki parola adlı alan (kullanıcı alanı yok)"
_IN_BODY: Final[str] = "gövdedeki parola alanı"
_IN_HEADER: Final[str] = "Authorization başlığı"


def _find_places(request: HttpMessage) -> list[str]:
    """Giriş bilgisinin istekte bulunduğu yerler; değerin kendisi hiçbir yerde kullanılmaz."""
    if not request.has_credentials:
        return []  # isteklerin çoğu burada çıkar
    target, body = request.target or "", request.body_start
    places = []
    if has_password_field(target):
        places.append(_IN_ADDRESS if _USER_FIELD.search(target) else _IN_LONE_ADDRESS)
    if has_password_field(body):
        places.append(_IN_BODY)
    # Maskelenmiş alan hiç yoksa bilgi başlıktadır. Yalnız token maskelenmişse başlığın
    # varlığı bilinemez; o istek sayılmaz.
    if not places and _MASK not in target and _MASK not in body:
        places.append(_IN_HEADER)
    return places


def detect_cleartext_credentials(ctx: DetectionContext) -> list[ThreatFinding]:
    """Parolayı şifresiz HTTP ile alan web servislerini bulur; servis başına tek bulgu verir.

    GİZLİLİK: parola, kullanıcı adı, istenen adres ve Host kanıta, açıklamaya ya da loga
    YAZILMAZ; adresin yolunda da kullanıcı adı olabilir. Analist isteği paket numarasından bulur.

    Bu bir saldırı değil açıklıktır: ağı dinleyen herkes parolayı okuyabilir. Parola alanı
    MEDIUM, yalnız başlık LOW'dur; çünkü başlığın düz parola (Basic) mı yoksa parolayı açık
    etmeyen bir yöntem (Digest, NTLM) mi olduğu okuyucudan bilinemez.
    """
    logger.info("Şifresiz giriş bilgisi kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    found_requests: list[tuple[PacketInfo, list[str]]] = []
    servers_by_client: dict[str, set[str]] = defaultdict(set)
    for packet in ctx.packets:
        message = packet.app
        if (
            not isinstance(message, HttpMessage) or message.is_response or packet.epoch_time <= 0
            or packet.src_ip is None or packet.dst_ip is None or packet.dst_port is None
        ):
            continue
        for request in split_messages(message):
            if places := _find_places(request):
                found_requests.append((packet, places))
                servers_by_client[packet.src_ip].add(packet.dst_ip)

    # Çok sunucuya gönderen istemci tek bulguda toplanır, ötekiler servis başına.
    found_requests.sort(key=lambda item: item[0].epoch_time)
    groups: dict[tuple[str, int | None], list[tuple[PacketInfo, list[str]]]] = defaultdict(list)
    for packet, places in found_requests:
        by_client = len(servers_by_client[packet.src_ip]) >= _MERGE_SERVER_COUNT
        key = (packet.src_ip, None) if by_client else (packet.dst_ip, packet.dst_port)
        groups[key].append((packet, places))

    for (address, server_port), requests in groups.items():
        servers = {packet.dst_ip for packet, _ in requests}
        clients = {packet.src_ip for packet, _ in requests}
        places = sorted({place for _, found in requests for place in found})
        first, last = requests[0][0], requests[-1][0]
        certain = _IN_ADDRESS in places or _IN_BODY in places
        target = (
            f"{len(servers)} farklı web sunucusuna" if server_port is None
            else f"{address} adresindeki web servisine (port {server_port})"
        )
        findings.append(
            ThreatFinding(
                rule_id="SEC-CLEARTEXT-CRED-001",
                title="Şifresiz Giriş Bilgisi Gönderimi",
                severity=ThreatSeverity.MEDIUM if certain else ThreatSeverity.LOW,
                description=(
                    f"{target} {len(clients)} istemciden "
                    f"{len(requests)} istekte şifresiz bağlantı üzerinden giriş bilgisi gönderildi. "
                    f"Bulunduğu yer: {', '.join(places)}. "
                    + (
                        "Trafiği görebilen herkes parolayı okuyabilir. " if certain
                        else "Alanın gerçekten parola olduğu kesin değil; istek incelenmeli. "
                    )
                    + "Değerler rapora bilerek yazılmamıştır."
                ),
                evidence={
                    "request_count": len(requests),
                    "distinct_source_count": len(clients),
                    # Rapor aynı sunucunun farklı portlarını bu alanla ayrı olay sayar.
                    **({"target_port": server_port} if server_port is not None else {}),
                    "distinct_host_count": len(servers),
                    "credential_places": places,
                    "sampled_packet_ids": [packet.id for packet, _ in requests[:10]],
                    "first_seen_epoch": first.epoch_time,
                    "last_seen_epoch": last.epoch_time,
                    "sampled_sources": sorted(clients)[:10],
                },
                source=first.src_ip if len(clients) == 1 else "VARIOUS",
                destination=address if server_port is not None else None,
                timestamp=first.epoch_time,
            )
        )

    logger.info("Şifresiz giriş bilgisi kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
