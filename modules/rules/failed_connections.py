# modules/rules/failed_connections.py
"""Yanıtsız bağlantı kuralları: SEC-FAILED-TCP-001 ve SEC-HOST-SWEEP-001."""
import logging
from collections import defaultdict

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_count_windows, slide_distinct_windows

logger = logging.getLogger(__name__)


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
    """
    logger.info("Host Sweep kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.HOST_SWEEP_TIME_WINDOW_SECONDS
    threshold = config.HOST_SWEEP_HOST_THRESHOLD

    buckets: dict[tuple[str, int], list[PacketInfo]] = defaultdict(list)
    for pkt in ctx.failed_syns:
        if (pkt.src_ip, pkt.dst_ip, pkt.dst_port) not in ctx.answered_services:
            buckets[(pkt.src_ip, pkt.dst_port)].append(pkt)  # type: ignore[index]

    for (src_ip, dst_port), syns in buckets.items():
        sorted_pkts = sorted(syns, key=lambda p: p.epoch_time)
        for left, right, hosts in slide_distinct_windows(
            sorted_pkts, time_window, threshold, lambda p: p.dst_ip
        ):
            findings.append(
                ThreatFinding(
                    rule_id="SEC-HOST-SWEEP-001",
                    title="Yatay Tarama Tespiti (Host Sweep)",
                    severity=ThreatSeverity.HIGH,
                    description=(
                        f"{src_ip} adresi {time_window} saniye içinde {len(hosts)} farklı "
                        f"hostun {dst_port} portuna yanıtsız bağlantı denemesi yaptı."
                    ),
                    evidence={
                        "distinct_host_count": len(hosts),
                        "target_port": dst_port,
                        "time_window_seconds": time_window,
                        "first_seen_epoch": sorted_pkts[left].epoch_time,
                        "last_seen_epoch": sorted_pkts[right - 1].epoch_time,
                        "sampled_hosts": sorted(str(h) for h in hosts)[:10],
                    },
                    source=src_ip,
                    destination=None,
                    timestamp=sorted_pkts[left].epoch_time,
                )
            )

    logger.info("Host Sweep kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
