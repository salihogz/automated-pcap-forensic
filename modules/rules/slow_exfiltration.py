# modules/rules/slow_exfiltration.py
"""Uzun süreye yayılmış veri sızdırma kuralı: SEC-SLOW-EXFIL-001."""
import logging
from collections import defaultdict
from typing import NamedTuple

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host, share_network
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow
from modules.rules.windows import slide_count_windows

logger = logging.getLogger(__name__)

type HostPair = tuple[str, str]

_BACKUP_NOTE = "Yavaş veri sızdırma olabilir; yedekleme ve bulut eşitlemesi de aynı izi bırakır."
_WEAK_NOTE = (
    "Karşı taraf da azımsanmayacak veri gönderdiği için iz zayıftır; dosya yükleme, görüntülü görüşme ve ekran "
    "paylaşımı da böyle görünür."
)
_SPREAD_NOTE = (
    "Hiçbir hedef tek başına eşiğe ulaşmadı. Birkaç hedefe bölünmüş bir sızdırma olabilir; gün içinde birçok "
    "servise dosya yükleyen bir kullanıcı da aynı izi bırakır."
)


class _Upload(NamedTuple):
    """Dışarıya veri taşıyan tek bir bağlantı; yönü bağlantıyı kimin açtığından bağımsızdır."""

    epoch_time: float
    last_seen: float
    pair: HostPair
    port: int
    sent: int
    received: int
    is_one_way: bool  # oran bir görüşme ya da ekran paylaşımının üretemeyeceği kadar yüksek


def _find_upload(flow: Flow) -> _Upload | None:
    """Akış dışarıya tek yönlü bir aktarımsa onu iç uçtan dış uca doğru verir.

    Bağlantıyı dışarısı açmış olabilir (içerideki bir arka kapıdan dosya çekme),
    bu yüzden iki yön de sınanır. Yanıtsız akış sayılmaz: dışarıya yapılan bir
    SYN ya da UDP flood'u veri aktarımı değildir.
    """
    ratio = config.SLOW_EXFIL_WEAK_SENT_RATIO
    if not flow.sent_packets or not flow.received_packets:
        return None
    if flow.sent_bytes >= ratio * flow.received_bytes:
        pair, sent, received = (flow.src_ip, flow.dst_ip), flow.sent_bytes, flow.received_bytes
    elif flow.received_bytes >= ratio * flow.sent_bytes:
        pair, sent, received = (flow.dst_ip, flow.src_ip), flow.received_bytes, flow.sent_bytes
    else:
        return None

    inner, outer = pair
    if not is_external_host(outer):
        return None
    # IPv6'da iç makineler de genel adres taşır; orada bağlantıyı açıp veri
    # yükleyen taraf içeride sayılır (SEC-EXFIL-001 ile aynı kabul).
    if is_external_host(inner) and (":" not in inner or inner != flow.src_ip or share_network(inner, outer)):
        return None
    return _Upload(
        flow.first_seen, flow.last_seen, pair, flow.dst_port, sent, received,
        sent >= config.SLOW_EXFIL_MIN_SENT_RATIO * received,
    )


def _find_fast_pairs(packets: list[PacketInfo], pairs: set[HostPair]) -> set[HostPair]:
    """SEC-EXFIL-001'in zaten bildirdiği çiftler; aynı aktarım ikinci kez raporlanmaz."""
    buckets: dict[HostPair, list[PacketInfo]] = defaultdict(list)
    for packet in packets:
        pair = (packet.src_ip, packet.dst_ip)
        if pair in pairs and packet.epoch_time > 0:
            buckets[pair].append(packet)
    return {
        pair for pair, sent in buckets.items()
        if any(slide_count_windows(
            sorted(sent, key=lambda packet: packet.epoch_time),
            config.EXFILTRATION_TIME_WINDOW_SECONDS, config.EXFILTRATION_THRESHOLD, lambda packet: packet.length,
        ))
    }


def _build_finding(
    window: list[_Upload], source: str, destination: str | None, severity: ThreatSeverity, note: str
) -> ThreatFinding:
    sent, received = sum(item.sent for item in window), sum(item.received for item in window)
    first_seen, last_seen = window[0].epoch_time, max(item.last_seen for item in window)
    hosts = sorted({item.pair[1] for item in window})
    target = f"{destination} dış adresine" if destination else f"{len(hosts)} farklı dış adrese"
    return ThreatFinding(
        rule_id="SEC-SLOW-EXFIL-001",
        title="Uzun Süreye Yayılmış Veri Sızdırma Şüphesi",
        severity=severity,
        description=(
            f"{source} adresi {target} {(last_seen - first_seen) / 60:.0f} dakikaya yayılan "
            f"{len(window)} bağlantıyla {sent / 1024 ** 2:.1f} MB gönderdi, karşılığında yalnız "
            f"{received / 1024 ** 2:.1f} MB aldı. {note}"
        ),
        evidence={
            "total_bytes": sent,
            "total_received_bytes": received,
            "connection_count": len(window),
            "sampled_ports": sorted({item.port for item in window})[:10],
            "time_window_seconds": config.SLOW_EXFIL_TIME_WINDOW_SECONDS,
            "first_seen_epoch": first_seen,
            "last_seen_epoch": last_seen,
        } | ({} if destination else {"distinct_host_count": len(hosts), "sampled_hosts": hosts[:10]}),
        source=source,
        destination=destination,
        timestamp=first_seen,
    )


def detect_slow_exfiltration(ctx: DetectionContext) -> list[ThreatFinding]:
    """SEC-EXFIL-001'in hız eşiğinin altında kalan, saatlere yayılmış dışa aktarımı bulur.

    Oran BAĞLANTI başına aranır: aynı sunucudan yapılan bir indirme, ona giden
    aktarımı gizlemesin. Bir bağlantının bütün baytları başladığı ana yazılır;
    günlerce açık kalan tek bağlantıdan sızdırma da böylece görülür.

    Yedekleme ve bulut eşitlemesi aynı izi bırakır; bu yüzden önem MEDIUM'dur. Oranı daha düşük
    aktarım ve hiçbir hedefte eşiğe ulaşmayan toplam LOW'dur: sıradan kullanıcı da gün içinde
    birçok servise dosya yükler, ama veriyi üç hedefe bölmek bulguyu tamamen susturmamalıdır.
    """
    logger.info("Yavaş veri sızdırma kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.SLOW_EXFIL_TIME_WINDOW_SECONDS
    threshold = config.SLOW_EXFIL_THRESHOLD_BYTES

    uploads: dict[HostPair, list[_Upload]] = defaultdict(list)
    for flow in ctx.flows:
        upload = _find_upload(flow)
        if upload:
            uploads[upload.pair].append(upload)

    candidates = {pair for pair, items in uploads.items() if sum(item.sent for item in items) >= threshold}
    volumes: dict[str, int] = defaultdict(int)
    for pair, items in uploads.items():
        volumes[pair[0]] += sum(item.sent for item in items if item.is_one_way)
    # Kaynağın toplamı eşiği aşıyorsa hedeflerinin hepsi SEC-EXFIL-001'e karşı denetlenir.
    checked = candidates | {pair for pair in uploads if volumes[pair[0]] >= threshold}
    # Paketler yalnız aday varsa yeniden dolaşılır; sıradan kayıtlarda aday yoktur.
    reported = _find_fast_pairs(ctx.packets, checked) if checked else set()

    for pair in sorted(candidates - reported):
        for items, severity, note in (
            ([item for item in uploads[pair] if item.is_one_way], ThreatSeverity.MEDIUM, _BACKUP_NOTE),
            (uploads[pair], ThreatSeverity.LOW, _WEAK_NOTE),
        ):
            found = [
                _build_finding(items[left:right], *pair, severity, note)
                for left, right in slide_count_windows(items, time_window, threshold, lambda item: item.sent)
            ]
            if found:
                findings += found
                reported.add(pair)
                break

    spread: dict[str, list[_Upload]] = defaultdict(list)
    for pair in sorted(checked - reported):
        spread[pair[0]] += [item for item in uploads[pair] if item.is_one_way]
    for source, items in spread.items():
        items.sort(key=lambda item: item.epoch_time)
        findings += (
            _build_finding(items[left:right], source, None, ThreatSeverity.LOW, _SPREAD_NOTE)
            for left, right in slide_count_windows(items, time_window, threshold, lambda item: item.sent)
        )

    logger.info("Yavaş veri sızdırma kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
