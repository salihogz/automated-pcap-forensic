# modules/rules/failed_connections.py
"""Yanıtsız bağlantı kuralları: SEC-FAILED-TCP-001 ve SEC-HOST-SWEEP-001."""
import logging
from bisect import bisect_left, bisect_right
from collections import defaultdict
from typing import Final

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_count_windows, slide_distinct_windows

logger = logging.getLogger(__name__)

_WEB_PORTS: Final[frozenset[int]] = frozenset({80, 443})


def detect_failed_tcp_connections(ctx: DetectionContext) -> list[ThreatFinding]:
    """Yanıtlanmamış TCP bağlantı denemelerinin yoğunlaştığı pencereleri tespit eder.

    "Başarısız" tanımı: gönderilmiş bir SYN'e, `config.
    FAILED_TCP_HANDSHAKE_TIMEOUT_SECONDS` içinde karşılık gelen bir
    SYN-ACK ulaşmaması. RST ile reddedilenler de başarısız sayılır --
    SYN -> RST, port taramasının tipik imzasıdır.

    Sayılan birim PAKET DEĞİL BAĞLANTIDIR: yeniden gönderilen SYN'ler tek
    bir denemeye indirgenir (bkz. `collect_failed_syns`).

    BİLİNEN KAPSAM SINIRI: hedefin YANIT VERDİĞİ hacimsel bir SYN flood bu
    kuralın kapsamına girmez -- her SYN yanıtlandığı için hiçbiri
    "başarısız" değildir. Bu senaryo `detect_syn_flood` tarafından,
    kaynağa değil HEDEFE göre gruplanarak ayrıca ele alınır.

    Bir SYN ile ona ait SYN-ACK zıt yönlerde aktığı için eşleştirme,
    IP çifti kovalarından bağımsız, yön duyarsız bir bağlantı anahtarı
    üzerinden yapılır (bkz. `connection_key`). Bu ayrımın atlanması
    kuralın en ciddi yanlış-pozitif kaynağıydı: SYN-ACK hiçbir zaman
    SYN'in kovasında olmadığı için her SYN yanıtsız sayılıyor ve aynı
    hedefe 60 saniyede 20+ bağlantı açan sıradan bir istemci (tarayıcı,
    yedekleme ajanı, API çağıran servis) MEDIUM bulgu üretiyordu.
    """
    logger.info("Failed TCP Connections kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    time_window = config.FAILED_TCP_TIME_WINDOW_SECONDS
    threshold = config.FAILED_TCP_ATTEMPT_THRESHOLD


    # (src_ip, dst_ip) -> yanıtsız SYN'ler
    ip_pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)
    for pkt in ctx.failed_syns:
        ip_pair_buckets[(pkt.src_ip, pkt.dst_ip)].append(pkt)  # type: ignore[arg-type]

    for (src_ip, dst_ip), failed_syn_pkts in ip_pair_buckets.items():
        if len(failed_syn_pkts) < threshold:
            continue

        sorted_failed = sorted(failed_syn_pkts, key=lambda p: p.epoch_time)

        for left, right in slide_count_windows(sorted_failed, time_window, threshold):
            window_pkts = sorted_failed[left:right]
            count = len(window_pkts)
            first_seen = window_pkts[0].epoch_time
            last_seen = window_pkts[-1].epoch_time
            target_ports = sorted({p.dst_port for p in window_pkts if p.dst_port})[:10]

            finding = ThreatFinding(
                rule_id="SEC-FAILED-TCP-001",
                title="Yüksek Başarısız TCP Bağlantı Denemesi",
                severity=ThreatSeverity.MEDIUM,
                description=(
                    f"{src_ip} adresinden {dst_ip} adresine {time_window} saniye "
                    f"içinde {count} adet başarısız TCP bağlantı denemesi tespiti."
                ),
                evidence={
                    "failed_attempt_count": count,
                    "time_window_seconds": time_window,
                    "first_seen_epoch": first_seen,
                    "last_seen_epoch": last_seen,
                    "sampled_target_ports": target_ports,
                },
                source=src_ip,
                destination=dst_ip,
                timestamp=first_seen,
            )
            findings.append(finding)

    logger.info("Failed TCP Connections kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings


class _Browsing:
    """İstemcilerin internetten aldıkları: hangi adlar çözüldü, paketler ne zaman geldi.

    Tek geçişte kurulur; her pencere için kaydı yeniden taramak büyük kayıtta saniyeler sürüyordu.
    """

    def __init__(self, packets: list[PacketInfo], clients: set[str | None]) -> None:
        self._arrivals: dict[str | None, list[float]] = defaultdict(list)
        self._names: dict[str | None, set[str]] = defaultdict(set)
        external: dict[str, bool] = {}
        for packet in packets:
            client, source = packet.dst_ip, packet.src_ip
            if client not in clients or source is None or source == client:
                continue  # kendi kendine yolladığı DNS yanıtı taramayı örtmesin
            self._names[client].update(ip for ip, _name in packet.dns_answers)
            if source not in external:
                external[source] = is_external_host(source)
            if external[source]:
                self._arrivals[client].append(packet.epoch_time)
        for times in self._arrivals.values():
            times.sort()

    def named_web_servers(self, client: str | None, port: int, hosts: set[str]) -> set[str]:
        """Adını istemcinin öğrendiği genel web sunucuları: açtığı site, taradığı adres değil.

        Yalnız web portunda ve genel adreste: iç ağı tarayan araç da makine adlarını çözebilir.
        """
        if port not in _WEB_PORTS:
            return set()
        return {host for host in hosts & self._names[client] if is_external_host(host)}

    def was_offline(self, client: str | None, start: float, end: float) -> bool:
        """Bu aralıkta istemciye internetten hiç paket gelmedi mi?"""
        times = self._arrivals[client]
        return bisect_left(times, start) == bisect_right(times, end)


def detect_host_sweep(ctx: DetectionContext) -> list[ThreatFinding]:
    """Yatay tarama: tek kaynağın AYNI portu çok sayıda farklı hostta denemesi.

    Solucan yayılımının ve ağ keşfinin imzasıdır (ör. 200 hosta :445).
    Diğer tarama kuralları (kaynak, hedef) çiftine baktığı için her çiftte
    tek port görür ve hiçbiri tetiklenmez.

    Yalnızca YANITSIZ denemeler sayılır: bir tarayıcı da bir dakikada
    onlarca hosta :443 açar, ama onların neredeyse tamamı yanıt verir.
    Aynı istemciye kaydın başka bir anında yanıt vermiş host da sayılmaz:
    interneti 15 sn kesilen bir tarayıcının 34 yanıtsız sunucusu (CTU-Normal-28)
    tarama görünüyordu; tarayıcının denediği adreslerin çoğu ise hiç yanıt vermez.

    Hiç yanıt vermemiş sunucularda kesinti, adların DNS'te sorulmuş olmasından ve o sırada
    internetin tamamen susmasından anlaşılır. Bulgu susmaz, LOW olur: saldırgan da
    hedeflerinin adını önceden çözebilir.
    """
    logger.info("Host Sweep kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.HOST_SWEEP_TIME_WINDOW_SECONDS
    threshold = config.HOST_SWEEP_HOST_THRESHOLD

    buckets: dict[tuple[str, int], list[PacketInfo]] = defaultdict(list)
    for pkt in ctx.failed_syns:
        if (pkt.src_ip, pkt.dst_ip, pkt.dst_port) not in ctx.answered_services:
            buckets[(pkt.src_ip, pkt.dst_port)].append(pkt)  # type: ignore[index]

    browsing: _Browsing | None = None
    for (src_ip, dst_port), syns in buckets.items():
        sorted_pkts = sorted(syns, key=lambda p: p.epoch_time)
        for left, right, hosts in slide_distinct_windows(
            sorted_pkts, time_window, threshold, lambda p: p.dst_ip
        ):
            if browsing is None:
                browsing = _Browsing(ctx.packets, {client for client, _port in buckets})
            first_seen, last_seen = sorted_pkts[left].epoch_time, sorted_pkts[right - 1].epoch_time
            # Adı bilinmeyenler tek başına eşiği aşıyorsa adlı siteler taramayı örtemez.
            is_outage = (
                len(hosts - browsing.named_web_servers(src_ip, dst_port, hosts)) < threshold
                and browsing.was_offline(src_ip, first_seen, last_seen)
            )
            findings.append(
                ThreatFinding(
                    rule_id="SEC-HOST-SWEEP-001",
                    title="Yatay Tarama Tespiti (Host Sweep)",
                    severity=ThreatSeverity.LOW if is_outage else ThreatSeverity.HIGH,
                    description=(
                        f"{src_ip} adresi {time_window} saniye içinde {len(hosts)} farklı "
                        f"hostun {dst_port} portuna yanıtsız bağlantı denemesi yaptı."
                        + (" Hedefler adı DNS'te sorulmuş web siteleri ve o sırada internetten hiç yanıt gelmedi; "
                           "bağlantı kesintisi olabilir." if is_outage else "")
                    ),
                    evidence={
                        "distinct_host_count": len(hosts),
                        "target_port": dst_port,
                        "time_window_seconds": time_window,
                        "first_seen_epoch": first_seen,
                        "last_seen_epoch": last_seen,
                        "sampled_hosts": sorted(str(h) for h in hosts)[:10],
                    },
                    source=src_ip,
                    destination=None,
                    timestamp=first_seen,
                )
            )

    logger.info("Host Sweep kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
