# modules/rules/exfiltration.py
"""Veri sızdırma kuralı: SEC-EXFIL-001."""
import ipaddress
import logging
from collections import defaultdict

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import (
    ConnectionKey,
    Endpoint,
    connection_key,
    is_external_host,
)
from modules.rules.context import DetectionContext
from modules.rules.windows import RunningTotal, slide_count_windows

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
    if not is_external_host(dst_ip):
        return False
    try:
        return not ipaddress.ip_address(src_ip).is_global
    except ValueError:
        return False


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


_OPENED_OUTSIDE = " Bağlantıyı dış adres açtı; sunucu indirmesi olabilir."
_ASSUMED_SERVER = (
    " Kayıt bağlantının ortasında başladığı için kimin açtığı bilinmiyor; servis portundan gönderildi, "
    "sunucu indirmesi olabilir."
)
# UDP'de bağlantı kurma paketi yoktur. Yoğun akan bir akış saniyede çok kez görünür: kaydın ilk
# saniyesinde hiç görünmeyen akış, kayıt sırasında başlamıştır.
_UNDERWAY_SECONDS = 1.0
# 1024 altındaki UDP servislerinden yüklü veri sunan yalnız QUIC'tir; DNS, NTP ya da SNMP sunucusu
# tek bir istemciye saniyeler içinde onlarca MB göndermez.
_QUIC_PORT = 443
# Beş dakikalık bir görüntülü görüşme 65 MB gönderir ve CRITICAL sayılıyordu. Görüşmede karşıdan da
# görüntü gelir ve hız 8 Mbit/sn'yi aşmaz. Karşı uç saldırganınsa bunu taklit edebilir: bulgu LOW kalır.
_CALL_MIN_INBOUND_SHARE = 0.25
_CALL_MAX_BYTES_PER_SECOND = 1_000_000
_CALL = " Karşı taraftan da benzer hacimde veri geldi; görüntülü görüşme olabilir."


# Olağan portun yanına birkaç paketlik başka trafik karışması kararı değiştirmesin.
_MAX_UNUSUAL_SHARE = 0.1
_USUAL = " Aktarım yedekleme ve bulut eşitlemesinin de kullandığı bir porttan yapıldı; hacimden başka iz yok."


def _is_usual_upload(window: list[PacketInfo], total_bytes: int) -> bool:
    """Aktarım, yüklü veri göndermenin olağan olduğu portlardan mı yapıldı?"""
    unusual = sum(packet.length for packet in window if packet.dst_port not in config.EXFILTRATION_USUAL_PORTS)
    return unusual <= total_bytes * _MAX_UNUSUAL_SHARE


def _collect_started(ctx: DetectionContext) -> set[ConnectionKey]:
    """Başlangıcı kayıtta görülen bağlantılar."""
    capture_start = min((flow.first_seen for flow in ctx.flows), default=0.0)
    return {
        flow.key for flow in ctx.flows
        if flow.saw_start or (flow.protocol == "UDP" and flow.first_seen - capture_start > _UNDERWAY_SECONDS)
    }


def _describe_service(
    packet: PacketInfo, initiators: dict[ConnectionKey, Endpoint], started: set[ConnectionKey]
) -> str:
    """İçerideki sunucu, bağlantıyı DIŞARIDAN açan bir istemciye mi veri gönderiyor?

    Kayıt bağlantının ortasında başladıysa kimin açtığı bilinmez; servis
    portundan geçici porta giden trafik yanıt sayılır. FTP'nin etkin kipi
    istisnadır: veri bağlantısını 20. porttan karşı taraf açar ama dosyayı
    içerideki istemci yükler.

    Öyleyse gerekçesi (rapora yazılır), değilse boş metin.
    """
    if packet.src_port is None or packet.dst_port is None or packet.dst_port == 20:
        return ""
    key = connection_key(packet)
    if initiators.get(key) == (packet.dst_ip, packet.dst_port):
        return _OPENED_OUTSIDE
    is_service = packet.src_port == _QUIC_PORT if packet.transport_protocol == "UDP" else packet.src_port < 1024
    return _ASSUMED_SERVER if key not in started and is_service and packet.dst_port >= 1024 else ""


def _collect_egress(
    ctx: DetectionContext, threshold: int
) -> tuple[dict[tuple[str, str, str], list[PacketInfo]], set[tuple[str, str]]]:
    """(dışarı giden paketler, yönü akışı başlatan taraftan çıkarılan IPv6 çiftleri)."""
    initiators = ctx.initiators
    started: set[ConnectionKey] | None = None

    # Yön kararı çift başına bir kez verilir; adresleri her paket için
    # yeniden ayrıştırmak milyonlarca pakette kuralın en pahalı adımıydı.
    private_egress: dict[tuple[str, str], bool] = {}
    inferred_pairs: set[tuple[str, str]] = set()

    egress: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)
    # (src_ip, dst_ip, sunucu indirmesi sayılma gerekçesi) -> yalnızca egress trafiği
    pair_buckets: dict[tuple[str, str, str], list[PacketInfo]] = defaultdict(list)

    for pkt in ctx.packets:
        if not (pkt.src_ip and pkt.dst_ip and pkt.epoch_time > 0):
            continue
        pair = (pkt.src_ip, pkt.dst_ip)
        if pair not in private_egress:
            private_egress[pair] = _is_egress_traffic(*pair)
        if private_egress[pair]:
            egress[pair].append(pkt)
        elif pkt.is_ipv6 and _is_inferred_ipv6_egress(pkt, initiators):
            inferred_pairs.add(pair)
            pair_buckets[(*pair, "")].append(pkt)

    for pair, packets in egress.items():
        if sum(p.length for p in packets) < threshold:
            continue
        if started is None:
            started = _collect_started(ctx)
        for pkt in packets:
            pair_buckets[(*pair, _describe_service(pkt, initiators, started))].append(pkt)
    return pair_buckets, inferred_pairs


def _collect_inbound(ctx: DetectionContext, pairs: set[tuple[str, str]]) -> dict[tuple[str, str], RunningTotal]:
    """(iç, dış) çifti başına dışarıdan gelen UDP hacmi."""
    inbound: dict[tuple[str, str], list[tuple[float, int]]] = defaultdict(list)
    for pkt in ctx.packets:
        if pkt.transport_protocol == "UDP" and pkt.src_ip and pkt.dst_ip and (pkt.dst_ip, pkt.src_ip) in pairs:
            inbound[pkt.dst_ip, pkt.src_ip].append((pkt.epoch_time, pkt.length))
    return {pair: RunningTotal(parts) for pair, parts in inbound.items()}


def _is_call(window: list[PacketInfo], total_bytes: int, inbound: RunningTotal | None) -> bool:
    """Görüntülü görüşme gibi iki yönlü, orta hızda bir UDP akışı mı?"""
    # Aynı sunucuyla görüşmenin yanında birkaç TCP paketi de geçer.
    if inbound is None or sum(p.length for p in window if p.transport_protocol != "UDP") > total_bytes * 0.02:
        return False
    start, end = window[0].epoch_time, window[-1].epoch_time
    return (
        inbound.between(start, end) >= total_bytes * _CALL_MIN_INBOUND_SHARE
        and total_bytes <= _CALL_MAX_BYTES_PER_SECOND * (end - start)
    )


def detect_exfiltration(ctx: DetectionContext) -> list[ThreatFinding]:
    """Zaman penceresi içinde aşırı dışa veri aktarımını (Data Exfiltration) tespit eder.

    Hacim sabit bir `config.EXFILTRATION_TIME_WINDOW_SECONDS` penceresi İÇİNDE ölçülür. Kaydın
    toplamına bakılsaydı birkaç saate yayılan 60 MB'lık bir güncelleme, aynı veriyi 10 saniyede
    sızdıran saldırıyla aynı CRITICAL sonucunu alırdı.
    """
    logger.info("Exfiltration kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    time_window = config.EXFILTRATION_TIME_WINDOW_SECONDS
    threshold = config.EXFILTRATION_THRESHOLD

    pair_buckets, inferred_pairs = _collect_egress(ctx, threshold)
    inbound = _collect_inbound(ctx, {(src, dst) for src, dst, _served in pair_buckets}) if pair_buckets else {}
    for (src_ip, dst_ip, served), pair_packets in pair_buckets.items():
        # Hızlı ön-eleme: bir pencerenin byte toplamı, tüm çiftin
        # toplamını asla aşamaz; çiftin toplamı eşiğin altındaysa hiçbir
        # pencere de eşiği geçemez (ICMP flood/failed-TCP kurallarındaki
        # "len(...) < threshold: continue" ön-elemesiyle aynı desen).
        if sum(p.length for p in pair_packets) < threshold:
            continue
        inferred = (src_ip, dst_ip) in inferred_pairs
        # Dışarıdan bağlanan istemciye dosya sunmak sunucunun işidir. Yine de LOW olarak
        # yazılır: ele geçirilmiş sunucudan veri çekmek de aynı izi bırakır.
        severity = ThreatSeverity.HIGH if inferred else ThreatSeverity.CRITICAL
        note = " (IPv6: iç/dış yönü, akışı başlatan taraftan çıkarıldı.)" if inferred else ""
        if served:
            severity, note = ThreatSeverity.LOW, served

        sorted_pkts = sorted(pair_packets, key=lambda p: p.epoch_time)

        for left, right in slide_count_windows(
            sorted_pkts, time_window, threshold, weight_fn=lambda p: p.length
        ):
            window_pkts = sorted_pkts[left:right]
            total_bytes = sum(p.length for p in window_pkts)
            first_seen = window_pkts[0].epoch_time
            last_seen = window_pkts[-1].epoch_time
            mb_size = total_bytes / (1024 * 1024)
            is_usual = not served and _is_usual_upload(window_pkts, total_bytes)
            is_call = not served and _is_call(window_pkts, total_bytes, inbound.get((src_ip, dst_ip)))

            finding = ThreatFinding(
                rule_id="SEC-EXFIL-001",
                title="Yüksek Hacimli Veri Sızdırma (Data Exfiltration) Tespiti",
                severity=(
                    ThreatSeverity.LOW if is_call else ThreatSeverity.MEDIUM if is_usual else severity
                ),
                description=(
                    f"{src_ip} iç IP adresinden {dst_ip} dış IP adresine {time_window} "
                    f"saniye içinde {mb_size:.2f} MB boyutunda şüpheli veri aktarımı tespiti yapıldı."
                    + note + (_CALL if is_call else _USUAL if is_usual else "")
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
