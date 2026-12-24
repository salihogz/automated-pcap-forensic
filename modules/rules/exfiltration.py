# modules/rules/exfiltration.py
"""Veri sızdırma kuralı: SEC-EXFIL-001."""
import ipaddress
import logging
from collections import defaultdict
from functools import lru_cache

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import (
    ConnectionKey,
    Endpoint,
    connection_key,
)
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_count_windows

logger = logging.getLogger(__name__)


def _is_egress_traffic(src_ip: str, dst_ip: str) -> bool:
    """Trafiğin iç ağdan genel (public) ağa doğru olup olmadığını denetler.

    `is_global` MULTICAST adresleri için de True döner (239.255.255.250
    SSDP, 224.0.0.251 mDNS, ff02::fb ...). Multicast bir dış hedef host
    DEĞİL, yerel ağın kendi içindeki bir dağıtım grubudur; oraya giden
    trafik ağdan hiç çıkmaz. Bu adresler ayrıca elenmezse, yüksek hacimli
    yerel yayın trafiği (ör. bir medya sunucusunun SSDP/DLNA duyuruları
    veya çok yayınlı video akışı) SEC-EXFIL-001 tarafından "dış IP'ye veri
    sızdırma" olarak CRITICAL severity ile raporlanır — raporun en ağır
    bulgusu tamamen yanlış-pozitif olur. Aynı eleme main.py'de dış Threat
    Intel sorguları için de yapılır (bkz. main._is_public_ip).
    """
    if not _is_external_host(dst_ip):
        return False
    try:
        return not ipaddress.ip_address(src_ip).is_global
    except ValueError:
        return False


@lru_cache(maxsize=65536)
def _is_external_host(ip: str) -> bool:
    """Genel ağdaki tekil bir host mu? (multicast grubu ve bozuk adres değildir)

    Önbellek hedefler içindir: sahte kaynaklı bir flood'da her paket yeni bir
    (kaynak, hedef) çiftidir ama hedef hep aynıdır; adres her çift için yeniden
    ayrıştırıldığında bu kural bütün tespit süresinin %40'ını harcıyordu.
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


def _is_inferred_ipv6_egress(
    packet: PacketInfo, initiators: dict[ConnectionKey, Endpoint]
) -> bool:
    """IPv6'da "içeriden dışarıya" yönünü akışı başlatan taraftan ÇIKARIR.

    IPv6'da NAT yoktur; iç hostlar da genel (global) adres taşır. "Kaynak
    genel değilse içeridedir" ölçütü bu yüzden IPv6 sızdırmasını hiç
    görmüyordu. Akışı başlatıp dışarı veri YÜKLEYEN taraf iç host sayılır:
    indirmede veriyi gönderen karşı taraftır, kural tetiklenmez.
    """
    try:
        src, dst = ipaddress.ip_address(packet.src_ip or ""), ipaddress.ip_address(packet.dst_ip or "")
    except ValueError:
        return False
    if src.version != 6 or dst.version != 6 or dst.is_multicast:
        return False
    if not (src.is_global and dst.is_global) or int(src) >> 64 == int(dst) >> 64:
        return False
    key = connection_key(packet)
    return initiators.get(key) == (packet.src_ip, packet.src_port or 0)


def detect_exfiltration(ctx: DetectionContext) -> list[ThreatFinding]:
    """Zaman penceresi içinde aşırı dışa veri aktarımı (Data Exfiltration) durumlarını tespit eder.

    NOT: Önceki sürüm zaman penceresi kullanmıyordu; tüm capture boyunca
    biriken toplam byte doğrudan eşikle karşılaştırılıyordu. Bu, saatlerce
    süren bir capture'da tamamen sıradan bir indirme/video akışının bile
    (örn. birkaç saatte 60 MB'lık bir işletim sistemi güncellemesi) 10
    saniyede aynı hacmi bir C2'ye sızdıran bir saldırıyla AYNI CRITICAL
    skoru üretmesine yol açıyordu — hacim hiçbir zaman hıza/zamana göre
    değerlendirilmiyordu. Diğer kayan-pencere kurallarıyla (ICMP flood,
    failed-TCP, DNS tunneling) aynı `slide_count_windows` mekanizması
    `weight_fn=lambda p: p.length` ile yeniden kullanılarak artık hacim,
    sabit bir `config.EXFILTRATION_TIME_WINDOW_SECONDS` penceresi
    İÇİNDE ölçülür; bu "kısa sürede yüksek hacim" olan gerçek sızdırma
    davranışını "yavaş ve sürekli" sıradan trafikten ayırır.
    """
    logger.info("Exfiltration kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    time_window = config.EXFILTRATION_TIME_WINDOW_SECONDS
    threshold = config.EXFILTRATION_THRESHOLD

    initiators = ctx.initiators

    # Yön kararı çift başına bir kez verilir; adresleri her paket için
    # yeniden ayrıştırmak milyonlarca pakette kuralın en pahalı adımıydı.
    private_egress: dict[tuple[str, str], bool] = {}
    inferred_pairs: set[tuple[str, str]] = set()

    # (src_ip, dst_ip) -> list[PacketInfo] (yalnızca egress trafiği)
    pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)

    for pkt in ctx.packets:
        if not (pkt.src_ip and pkt.dst_ip and pkt.epoch_time > 0):
            continue
        pair = (pkt.src_ip, pkt.dst_ip)
        if pair not in private_egress:
            private_egress[pair] = _is_egress_traffic(*pair)
        if private_egress[pair]:
            pair_buckets[pair].append(pkt)
        elif pkt.is_ipv6 and _is_inferred_ipv6_egress(pkt, initiators):
            inferred_pairs.add(pair)
            pair_buckets[pair].append(pkt)

    for (src_ip, dst_ip), pair_packets in pair_buckets.items():
        # Hızlı ön-eleme: bir pencerenin byte toplamı, tüm çiftin
        # toplamını asla aşamaz; çiftin toplamı eşiğin altındaysa hiçbir
        # pencere de eşiği geçemez (ICMP flood/failed-TCP kurallarındaki
        # "len(...) < threshold: continue" ön-elemesiyle aynı desen).
        if sum(p.length for p in pair_packets) < threshold:
            continue
        inferred = (src_ip, dst_ip) in inferred_pairs

        sorted_pkts = sorted(pair_packets, key=lambda p: p.epoch_time)

        for left, right in slide_count_windows(
            sorted_pkts, time_window, threshold, weight_fn=lambda p: p.length
        ):
            window_pkts = sorted_pkts[left:right]
            total_bytes = sum(p.length for p in window_pkts)
            first_seen = window_pkts[0].epoch_time
            last_seen = window_pkts[-1].epoch_time
            mb_size = total_bytes / (1024 * 1024)

            finding = ThreatFinding(
                rule_id="SEC-EXFIL-001",
                title="Yüksek Hacimli Veri Sızdırma (Data Exfiltration) Tespiti",
                severity=ThreatSeverity.HIGH if inferred else ThreatSeverity.CRITICAL,
                description=(
                    f"{src_ip} iç IP adresinden {dst_ip} dış IP adresine {time_window} "
                    f"saniye içinde {mb_size:.2f} MB boyutunda şüpheli veri aktarımı tespiti yapıldı."
                    + (
                        " (IPv6: iç/dış yönü, akışı başlatan taraftan çıkarıldı.)"
                        if inferred else ""
                    )
                ),
                evidence={
                    "total_bytes": total_bytes,
                    "total_megabytes": round(mb_size, 2),
                    "threshold_bytes": threshold,
                    "time_window_seconds": time_window,
                    "first_seen_epoch": first_seen,
                    "last_seen_epoch": last_seen,
                },
                source=src_ip,
                destination=dst_ip,
                timestamp=first_seen,
            )
            findings.append(finding)

    logger.info("Exfiltration kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
