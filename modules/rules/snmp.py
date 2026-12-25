# modules/rules/snmp.py
"""Varsayılan SNMP parolası kuralı: SEC-SNMP-DEFAULT-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Final

import config
from modules.app_layer.snmp import SnmpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

_SNMP_PORT: Final[int] = 161
_REQUESTS: Final[frozenset[str]] = frozenset({"GET", "GETNEXT", "GETBULK", "SET"})
_SAMPLE_SIZE: Final[int] = 10


@dataclass(frozen=True, slots=True)
class _Access:
    """Bir cihazın varsayılan adla gelen isteğe verdiği yanıt ya da yanıtsız kalan istek."""

    epoch_time: float
    client: str
    device: str


def _collect(packets: list[PacketInfo]) -> tuple[list[_Access], list[_Access], list[_Access]]:
    """(kabul edilen okumalar, kabul edilen değişiklikler, istekler), zaman sırasında."""
    messages = [
        packet for packet in packets
        if isinstance(packet.app, SnmpMessage) and packet.app.is_default_community
        and packet.epoch_time > 0 and packet.src_ip and packet.dst_ip
    ]
    messages.sort(key=lambda packet: packet.epoch_time)
    reads: list[_Access] = []
    changes: list[_Access] = []
    requests: list[_Access] = []
    pending_sets: set[tuple[str, int | None, str, int | None]] = set()
    for packet in messages:
        message = packet.app
        if packet.dst_port == _SNMP_PORT and message.operation in _REQUESTS:
            requests.append(_Access(packet.epoch_time, packet.src_ip, packet.dst_ip))
            key = (packet.src_ip, packet.src_port, packet.dst_ip, message.request_id)
            # Numara yeniden kullanılabilir: sonraki okumanın yanıtı değişiklik sanılmasın.
            if message.operation == "SET":
                pending_sets.add(key)
            else:
                pending_sets.discard(key)
        elif packet.src_port == _SNMP_PORT and message.operation == "RESPONSE":
            access = _Access(packet.epoch_time, packet.dst_ip, packet.src_ip)
            key = (packet.dst_ip, packet.dst_port, packet.src_ip, message.request_id)
            if key in pending_sets:
                pending_sets.discard(key)
                # Reddedilen değişiklik de adın OKUMA için geçerli olduğunu gösterir.
                (reads if message.error_status else changes).append(access)
            else:
                reads.append(access)
    return reads, changes, requests


def _accepted_finding(accesses: list[_Access], is_change: bool) -> ThreatFinding:
    """Varsayılan adı kabul eden cihazlar tek bulguda: izleme sunucusu yüzlercesini sorgular."""
    devices = sorted({access.device for access in accesses})
    clients = sorted({access.client for access in accesses})
    single = devices[0] if len(devices) == 1 else None
    effect = (
        "ayarını bu parolayla değiştiren bir istek kabul edildi; cihaz ele geçirilebilir ya da ayarları bozulabilir"
        if is_change
        else "bilgilerini bu parolayla herkes okuyabilir; ağ haritası, sürüm ve kullanıcı bilgisi sızabilir"
    )
    return ThreatFinding(
        rule_id="SEC-SNMP-DEFAULT-001",
        title="Varsayılan SNMP Parolasıyla Değişiklik" if is_change else "Varsayılan SNMP Parolası Kullanan Cihaz",
        # Yalnız okuma zayıflık bildirimidir: ofis yazıcısının durumunu soran Windows da bunu üretir.
        severity=ThreatSeverity.HIGH if is_change else ThreatSeverity.LOW,
        description=(
            f"{single or f'{len(devices)} cihaz'} fabrika çıkışı SNMP topluluk adını (parolasını) kabul ediyor. "
            f"Cihazın {effect}. İsteği gönderen bir izleme sistemi de olabilir; sorun parolanın kendisidir."
        ),
        evidence={
            "distinct_host_count": len(devices),
            "sampled_hosts": devices[:_SAMPLE_SIZE],
            "distinct_source_count": len(clients),
            "sampled_sources": clients[:_SAMPLE_SIZE],
            "reply_count": len(accesses),
            "first_seen_epoch": accesses[0].epoch_time,
            "last_seen_epoch": accesses[-1].epoch_time,
        },
        source=single or "VARIOUS",
        timestamp=accesses[0].epoch_time,
    )


def _search_findings(requests: list[_Access], answered: set[str]) -> list[ThreatFinding]:
    """Varsayılan adı yanıt vermeyen çok sayıda adreste deneyen istemciler."""
    time_window = config.SNMP_SEARCH_TIME_WINDOW_SECONDS
    clients: dict[str, list[_Access]] = defaultdict(list)
    for request in requests:
        if request.device not in answered:
            clients[request.client].append(request)

    findings: list[ThreatFinding] = []
    for client, attempts in clients.items():
        # Süren tarama her pencerede yeniden bildirilmez; ilk pencere olayı gösterir.
        window = next(
            slide_distinct_windows(attempts, time_window, config.SNMP_SEARCH_HOST_THRESHOLD, lambda a: a.device), None
        )
        if window is None:
            continue
        left, right, devices = window
        findings.append(
            ThreatFinding(
                rule_id="SEC-SNMP-DEFAULT-001",
                title="Varsayılan SNMP Parolası Denemesi",
                severity=ThreatSeverity.LOW,
                description=(
                    f"{client} adresi {time_window} saniye içinde yanıt vermeyen {len(devices)} farklı adreste "
                    "varsayılan SNMP parolasını denedi. Açık cihaz arayan bir tarama olabilir; ağ envanteri ve "
                    "yazıcı bulma yazılımları da aynı izi bırakır, kaynak adres sahte de olabilir."
                ),
                evidence={
                    "unanswered_host_count": len(devices),
                    "packet_count": right - left,
                    "time_window_seconds": time_window,
                    "sampled_hosts": sorted(str(ip) for ip in devices)[:_SAMPLE_SIZE],
                    "first_seen_epoch": attempts[left].epoch_time,
                    "last_seen_epoch": attempts[right - 1].epoch_time,
                },
                source=client,
                timestamp=attempts[left].epoch_time,
            )
        )
    return findings


def detect_default_snmp(ctx: DetectionContext) -> list[ThreatFinding]:
    """Varsayılan SNMP topluluk adını kabul eden cihazları ve bu adı ağda arayanları bulur.

    Yanlış topluluk adına cihaz hiç yanıt vermez; bu yüzden YANIT kabulün kanıtıdır.
    Topluluk adı rapora yazılmaz, okuyucu onu zaten saklamaz.
    """
    logger.info("Varsayılan SNMP parolası kuralı çalıştırılıyor...")
    reads, changes, requests = _collect(ctx.app_packets)
    findings: list[ThreatFinding] = []
    if changes:
        findings.append(_accepted_finding(changes, is_change=True))
    if reads:
        findings.append(_accepted_finding(reads, is_change=False))
    findings.extend(_search_findings(requests, {access.device for access in (*reads, *changes)}))

    logger.info("Varsayılan SNMP parolası kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
