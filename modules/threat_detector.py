# modules/threat_detector.py
"""
Automated PCAP Forensic Analysis Tool - Threat Detector Engine
Kural tabanlı tehdit tespit motoru.
"""

import ipaddress
import logging
from collections import defaultdict
from collections.abc import Iterable

import config
from modules.models import GeneralStatistics, PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import (
    ConnectionKey,
    Endpoint,
    connection_key,
    is_initial_syn,
    is_valid_transport_packet,
)
from modules.rules.context import DetectionContext
from modules.rules.dns_names import (
    compute_base_domain,
    dns_client,
    earliest_packet,
    first_valid_time,
    is_infrastructure_name,
    looks_generated,
    shannon_entropy,
)
from modules.rules.windows import slide_count_windows, slide_distinct_windows

logger = logging.getLogger(__name__)


class ThreatDetector:
    """Paket akışını analiz ederek adli bilişim bulguları üreten kural motoru."""

    def __init__(self, statistics: GeneralStatistics | None = None) -> None:
        self.statistics = statistics

    def detect(self, packets: Iterable[PacketInfo]) -> list[ThreatFinding]:
        """Verilen paket akışı üzerinde tüm tehdit tespit kurallarını çalıştırır."""
        findings: list[ThreatFinding] = []

        # Jeneratör/iteratör tipindeki girdiler listeye alınır: kurallar paket
        # listesini birden çok kez dolaşır, tek seferlik bir iteratör ilk
        # kuraldan sonra tükenmiş olurdu.
        #
        # Girdi ZATEN bir liste ise kopyalanmaz. `list(...)` içeriği değil
        # yalnızca işaretçileri kopyalar, ama bu bile paket başına 8 bayttır:
        # main.py'nin verdiği 10 milyon paketlik listede sırf bu kopya 80 MB
        # eder ve o sırada iki liste birden bellekte durur. PacketInfo frozen
        # olduğundan paylaşılan liste üzerinde çalışmak güvenlidir.
        packet_list = packets if isinstance(packets, list) else list(packets)
        if not packet_list:
            logger.info("Tehdit tespiti için paket bulunamadı (boş liste).")
            return findings

        logger.info("Tehdit tespit motoru başlatılıyor. Paket sayısı: %d", len(packet_list))

        ctx = DetectionContext(packet_list)

        findings.extend(self._detect_port_scan(ctx))
        findings.extend(self._detect_syn_scan(ctx))
        findings.extend(self._detect_syn_flood(ctx))
        findings.extend(self._detect_icmp_flood(ctx))
        findings.extend(self._detect_failed_tcp_connections(ctx))
        findings.extend(self._detect_host_sweep(ctx))
        findings.extend(self._detect_dns_tunneling(ctx))
        findings.extend(self._detect_long_domains(ctx))
        findings.extend(self._detect_dga_domains(ctx))
        findings.extend(self._detect_exfiltration(ctx))

        logger.info("Tehdit tespiti tamamlandı. Toplam %d bulgu üretildi.", len(findings))
        return findings

    @staticmethod
    def _is_probable_response_packet(packet: PacketInfo) -> bool:
        """Paketin, bir isteğe verilen YANIT olma olasılığının yüksek olup
        olmadığını kestirir (servis portundan ephemeral porta giden trafik).

        Port taraması, tarayıcının ephemeral kaynak portundan hedefteki
        SERVİS portlarına doğru yapılır. Ters yön (servis portu -> ephemeral
        port) bir taramanın değil, normal bir istemci-sunucu diyaloğunun
        dönüş bacağıdır. `_detect_port_scan` yalnızca farklı `dst_port`
        saydığı için bu ayrım yapılmazsa, istemcinin her sorgusuna farklı
        bir ephemeral porttan cevap veren sıradan bir DNS sunucusu
        (53 -> 33615, 53 -> 38777, 53 -> 50922 ...) "onlarca farklı porta
        erişim" olarak okunur ve tamamen temiz bir capture yanlışlıkla
        HIGH severity port taraması bulgusu üretir.

        BİLİNEN SINIRLILIK: Kaynak portunu bilinçli olarak düşük bir servis
        portuna sabitleyen taramalar (ör. `nmap -g 53`, güvenlik duvarı
        atlatma amaçlı) bu filtre tarafından elenir. Bu, bilinçli bir
        değiş-tokuştur: söz konusu teknik nadirdir, buna karşılık filtrenin
        engellediği yanlış-pozitif (her DNS/NTP/QUIC yanıtı) her capture'da
        ortaya çıkar ve raporun risk seviyesini tümüyle anlamsızlaştırır.
        TCP tabanlı taramalar ayrıca `_detect_syn_scan` tarafından bayrak
        (flag) düzeyinde, bu filtreden bağımsız olarak yakalanmaya devam eder.
        """
        src_port = packet.src_port
        dst_port = packet.dst_port
        if src_port is None or dst_port is None:
            return False
        return src_port < config.EPHEMERAL_PORT_MIN <= dst_port

    @staticmethod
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
        try:
            src_obj = ipaddress.ip_address(src_ip)
            dst_obj = ipaddress.ip_address(dst_ip)
        except ValueError:
            return False

        return (not src_obj.is_global) and dst_obj.is_global and not dst_obj.is_multicast

    @staticmethod
    def _scan_window_for_threshold(
        ip_pair: tuple[str, str],
        packets_for_pair: list[PacketInfo],
        time_window: int,
        port_threshold: int,
        rule_id: str,
        title: str,
        severity: ThreatSeverity,
        description_fmt: str,
    ) -> list[ThreatFinding]:
        """Aynı IP çifti için zaman penceresindeki port kümesini tarar ve bulgu üretir."""
        findings: list[ThreatFinding] = []
        if not packets_for_pair:
            return findings

        # Zaman sırasına göre sırala
        sorted_pkts = sorted(packets_for_pair, key=lambda p: p.epoch_time)
        src_ip, dst_ip = ip_pair

        for left, right, distinct_ports in slide_distinct_windows(
            sorted_pkts, time_window, port_threshold, lambda p: p.dst_port
        ):
            window_packets = sorted_pkts[left:right]
            first_seen = window_packets[0].epoch_time
            last_seen = window_packets[-1].epoch_time

            sampled_ports = sorted(distinct_ports)[:10]

            finding = ThreatFinding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                description=description_fmt.format(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    count=len(distinct_ports),
                    time_window=time_window,
                ),
                evidence={
                    "distinct_port_count": len(distinct_ports),
                    "time_window_seconds": time_window,
                    "first_seen_epoch": first_seen,
                    "last_seen_epoch": last_seen,
                    "sampled_ports": sampled_ports,
                    "total_packets_in_window": len(window_packets),
                    "transport_protocols": sorted(
                        {p.transport_protocol for p in window_packets if p.transport_protocol}
                    ),
                },
                source=src_ip,
                destination=dst_ip,
                timestamp=first_seen,
            )
            findings.append(finding)

        return findings

    def _detect_port_scan(self, ctx: DetectionContext) -> list[ThreatFinding]:
        """Aynı kaynak IP'nin aynı hedefe kısa sürede çok sayıda farklı portla erişimini tespit eder.

        Yalnızca akışı BAŞLATAN tarafın paketleri sayılır. Port numarasına bakan
        `_is_probable_response_packet` tek başına yetmez: NAT ve eski Windows
        istemcileri 32768'in altındaki portları kullanır ve böyle 15 istemciye
        yanıt veren sıradan bir web sunucusu port tarayıcı görünüyordu.
        """
        initiators = ctx.initiators
        logger.info("Port Scan kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        time_window = config.PORT_SCAN_TIME_WINDOW_SECONDS
        port_threshold = config.PORT_SCAN_PORT_THRESHOLD

        # (src_ip, dst_ip) -> list[PacketInfo]
        pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)

        for pkt in ctx.packets:
            if (
                is_valid_transport_packet(pkt)
                and not self._is_probable_response_packet(pkt)
                and initiators[connection_key(pkt)] == (pkt.src_ip, pkt.src_port or 0)
            ):
                pair_buckets[(pkt.src_ip, pkt.dst_ip)].append(pkt)  # type: ignore[arg-type]

        for (src_ip, dst_ip), pair_packets in pair_buckets.items():
            unique_ports = {p.dst_port for p in pair_packets if p.dst_port is not None}
            if len(unique_ports) < port_threshold:
                continue

            scan_findings = self._scan_window_for_threshold(
                ip_pair=(src_ip, dst_ip),
                packets_for_pair=pair_packets,
                time_window=time_window,
                port_threshold=port_threshold,
                rule_id="SEC-PORT-SCAN-001",
                title="Port Taraması Tespiti (Port Scan)",
                severity=ThreatSeverity.HIGH,
                description_fmt=(
                    "{src_ip} adresinden {dst_ip} adresine {time_window} saniye "
                    "içinde {count} farklı porta erişim tespiti yapıldı."
                ),
            )
            findings.extend(scan_findings)

        logger.info("Port Scan kuralı tamamlandı. %d bulgu üretildi.", len(findings))
        return findings

    def _detect_syn_scan(self, ctx: DetectionContext) -> list[ThreatFinding]:
        """SYN taraması (Stealth Scan) tespiti yapar."""
        logger.info("SYN Scan kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        time_window = config.SYN_SCAN_TIME_WINDOW_SECONDS
        port_threshold = config.SYN_SCAN_PORT_THRESHOLD

        pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)

        for pkt in ctx.packets:
            if is_valid_transport_packet(pkt) and is_initial_syn(pkt):
                pair_buckets[(pkt.src_ip, pkt.dst_ip)].append(pkt)  # type: ignore[arg-type]

        for (src_ip, dst_ip), pair_packets in pair_buckets.items():
            unique_ports = {p.dst_port for p in pair_packets if p.dst_port is not None}
            if len(unique_ports) < port_threshold:
                continue

            scan_findings = self._scan_window_for_threshold(
                ip_pair=(src_ip, dst_ip),
                packets_for_pair=pair_packets,
                time_window=time_window,
                port_threshold=port_threshold,
                rule_id="SEC-SYN-SCAN-001",
                title="SYN Taraması Tespiti (SYN Scan)",
                severity=ThreatSeverity.HIGH,
                description_fmt=(
                    "{src_ip} adresinden {dst_ip} adresine {time_window} saniye "
                    "içinde {count} farklı porta SYN taraması yapıldığı tespit edildi."
                ),
            )
            findings.extend(scan_findings)

        logger.info("SYN Scan kuralı tamamlandı. %d bulgu üretildi.", len(findings))
        return findings

    def _detect_syn_flood(self, ctx: DetectionContext) -> list[ThreatFinding]:
        """Tek bir hedef servise yönelen hacimsel SYN yoğunluğunu tespit eder.

        NEDEN AYRI BİR KURAL: Mevcut kuralların hiçbiri bu senaryoyu görmüyordu.
        `_detect_syn_scan` tek kaynaktan ÇOK SAYIDA FARKLI PORTA bakar; flood
        ise TEK PORTA yığılır, dolayısıyla o kuralın eşiğini hiç zorlamaz.
        `_detect_failed_tcp_connections` ise yalnızca YANITSIZ SYN'leri sayar;
        hedef SYN-ACK ile cevap veriyorsa (yani sunucu ayaktayken yapılan
        sıradan bir flood) hiçbir SYN "başarısız" görünmez. Sonuç, saniyede
        yüzlerce SYN alan bir servisin raporda hiç yer almamasıydı.

        HEDEFE göre gruplanır (kaynağa değil): flood'larda kaynak IP'ler
        genellikle sahtedir (spoofed) ve her paket farklı bir kaynaktan
        geliyormuş gibi görünür; kaynağa göre gruplamak saldırıyı binlerce
        tek paketlik kovaya bölerek görünmez kılardı.
        """
        logger.info("SYN Flood kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        time_window = config.SYN_FLOOD_TIME_WINDOW_SECONDS
        threshold = config.SYN_FLOOD_PACKET_THRESHOLD

        # (dst_ip, dst_port) -> saf SYN paketleri
        target_buckets: dict[tuple[str, int], list[PacketInfo]] = defaultdict(list)

        for pkt in ctx.packets:
            if (
                is_initial_syn(pkt)
                and pkt.dst_ip
                and pkt.dst_port
                and pkt.epoch_time > 0
            ):
                target_buckets[(pkt.dst_ip, pkt.dst_port)].append(pkt)

        for (dst_ip, dst_port), syn_pkts in target_buckets.items():
            if len(syn_pkts) < threshold:
                continue

            sorted_pkts = sorted(syn_pkts, key=lambda p: p.epoch_time)

            for left, right in slide_count_windows(sorted_pkts, time_window, threshold):
                window_pkts = sorted_pkts[left:right]
                count = len(window_pkts)
                sources = {p.src_ip for p in window_pkts if p.src_ip}
                first_seen = window_pkts[0].epoch_time
                last_seen = window_pkts[-1].epoch_time

                # Tek kaynaklı bir flood'da o kaynağı adlandırmak analiste
                # doğrudan bir pivot noktası verir; çok kaynaklıda "VARIOUS"
                # yazmak, uydurma bir tekil kaynak göstermekten dürüsttür.
                source = next(iter(sources)) if len(sources) == 1 else "VARIOUS"

                findings.append(
                    ThreatFinding(
                        rule_id="SEC-SYN-FLOOD-001",
                        title="TCP SYN Flood Saldırısı Tespiti",
                        severity=ThreatSeverity.HIGH,
                        description=(
                            f"{dst_ip}:{dst_port} hedefine {time_window} saniye içinde "
                            f"{count} adet TCP SYN paketi gönderildi "
                            f"({len(sources)} farklı kaynak IP)."
                        ),
                        evidence={
                            "packet_count": count,
                            "distinct_source_count": len(sources),
                            "target_port": dst_port,
                            "time_window_seconds": time_window,
                            "first_seen_epoch": first_seen,
                            "last_seen_epoch": last_seen,
                            "sampled_sources": sorted(sources)[:10],
                        },
                        source=source,
                        destination=dst_ip,
                        timestamp=first_seen,
                    )
                )

        logger.info("SYN Flood kuralı tamamlandı. %d bulgu üretildi.", len(findings))
        return findings

    # (ICMP, ICMPv6) mesaj tipleri.
    _ECHO_REQUEST_TYPES = (8, 128)
    _ECHO_REPLY_TYPES = (0, 129)

    def _detect_icmp_flood(self, ctx: DetectionContext) -> list[ThreatFinding]:
        """ICMP ve ICMPv6 Flood DoS/DDoS saldırılarını tespit eder.

        Kurbanın echo YANITLARI sayılmaz: 100 ping'e 100 yanıt dönen hedef de
        saldırgan olarak raporlanıyordu. Karşılığında istek bulunmayan yanıtlar
        (yansıtmalı/smurf saldırısı) sayılmaya devam eder.
        """
        logger.info("ICMP Flood kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        time_window = config.ICMP_FLOOD_TIME_WINDOW_SECONDS
        threshold = config.ICMP_FLOOD_PACKET_THRESHOLD

        pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)

        for pkt in ctx.packets:
            if (
                pkt.transport_protocol in ("ICMP", "ICMPv6")
                and pkt.src_ip
                and pkt.dst_ip
                and pkt.epoch_time
                and pkt.epoch_time > 0
            ):
                pair_buckets[(pkt.src_ip, pkt.dst_ip)].append(pkt)

        for (src_ip, dst_ip), pair_pkts in pair_buckets.items():
            replies = sum(p.icmp_type in self._ECHO_REPLY_TYPES for p in pair_pkts)
            requests = sum(
                p.icmp_type in self._ECHO_REQUEST_TYPES
                for p in pair_buckets.get((dst_ip, src_ip), [])
            )
            icmp_pkts = (
                [p for p in pair_pkts if p.icmp_type not in self._ECHO_REPLY_TYPES]
                if replies and requests >= replies
                else pair_pkts
            )
            if len(icmp_pkts) < threshold:
                continue

            sorted_pkts = sorted(icmp_pkts, key=lambda p: p.epoch_time)

            for left, right in slide_count_windows(sorted_pkts, time_window, threshold):
                window_pkts = sorted_pkts[left:right]
                count = len(window_pkts)
                first_seen = window_pkts[0].epoch_time
                last_seen = window_pkts[-1].epoch_time

                finding = ThreatFinding(
                    rule_id="SEC-ICMP-FLOOD-001",
                    title="ICMP Flood Saldırısı Tespiti",
                    severity=ThreatSeverity.HIGH,
                    description=(
                        f"{src_ip} adresinden {dst_ip} adresine {time_window} saniye "
                        f"içinde {count} adet ICMP paketi gönderildi."
                    ),
                    evidence={
                        "packet_count": count,
                        "time_window_seconds": time_window,
                        "first_seen_epoch": first_seen,
                        "last_seen_epoch": last_seen,
                    },
                    source=src_ip,
                    destination=dst_ip,
                    timestamp=first_seen,
                )
                findings.append(finding)

        logger.info("ICMP Flood kuralı tamamlandı. %d bulgu üretildi.", len(findings))
        return findings

    def _detect_host_sweep(self, ctx: DetectionContext) -> list[ThreatFinding]:
        """Yatay tarama: tek kaynağın AYNI portu çok sayıda farklı hostta denemesi.

        Solucan yayılımının ve ağ keşfinin imzasıdır (ör. 200 hosta :445).
        Diğer tarama kuralları (kaynak, hedef) çiftine baktığı için her çiftte
        tek port görür ve hiçbiri tetiklenmez.

        Yalnızca YANITSIZ denemeler sayılır: bir tarayıcı da bir dakikada
        onlarca hosta :443 açar, ama onların neredeyse tamamı yanıt verir.
        """
        logger.info("Host Sweep kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []
        time_window = config.HOST_SWEEP_TIME_WINDOW_SECONDS
        threshold = config.HOST_SWEEP_HOST_THRESHOLD

        buckets: dict[tuple[str, int], list[PacketInfo]] = defaultdict(list)
        for pkt in ctx.failed_syns:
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

    def _detect_failed_tcp_connections(self, ctx: DetectionContext) -> list[ThreatFinding]:
        """Yanıtlanmamış TCP bağlantı denemelerinin yoğunlaştığı pencereleri tespit eder.

        "Başarısız" tanımı: gönderilmiş bir SYN'e, `config.
        FAILED_TCP_HANDSHAKE_TIMEOUT_SECONDS` içinde karşılık gelen bir
        SYN-ACK ulaşmaması. RST ile reddedilenler de başarısız sayılır --
        SYN -> RST, port taramasının tipik imzasıdır.

        Sayılan birim PAKET DEĞİL BAĞLANTIDIR: yeniden gönderilen SYN'ler tek
        bir denemeye indirgenir (bkz. `collect_failed_syns`).

        BİLİNEN KAPSAM SINIRI: hedefin YANIT VERDİĞİ hacimsel bir SYN flood bu
        kuralın kapsamına girmez -- her SYN yanıtlandığı için hiçbiri
        "başarısız" değildir. Bu senaryo `_detect_syn_flood` tarafından,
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

    def _detect_dns_tunneling(self, ctx: DetectionContext) -> list[ThreatFinding]:
        """DNS Tünelleme (DNS Tunneling) şüphesini tespit eder.

        Sorgu SAYISI tek başına tünelleme kanıtı değildir. Kural eskiden yalnızca
        buna bakıyordu ve `api.github.com`'u dakikada 30 kez soran bir istemciye
        CRITICAL veriyordu. Tünelin asıl imzası, verinin alt alan adında
        taşınmasıdır; önbelleğe takılmamak için her sorgu FARKLIDIR. Aranan:

        * CRITICAL: veri taşıyabilecek (uzun alt alanlı ya da TXT/NULL/CNAME
          tipinde) çok sayıda FARKLI ad.
        * HIGH: aynı ada yoğun TXT/NULL/CNAME sorgusu. Veri burada yanıtla iner
          (komuta-kontrol kanalı), ad değişmek zorunda değildir.
        """
        logger.info("DNS Tunneling kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        time_window = config.DNS_TUNNEL_TIME_WINDOW_SECONDS
        query_threshold = config.DNS_TUNNEL_QUERY_COUNT_THRESHOLD
        suspicious_qtypes = set(config.DNS_TUNNEL_SUSPICIOUS_QTYPES)

        # (istemci, base_domain) -> (sorgular, yanıtlar)
        buckets: dict[tuple[str, str], tuple[list[PacketInfo], list[PacketInfo]]] = defaultdict(
            lambda: ([], [])
        )
        for pkt in ctx.packets:
            client = dns_client(pkt)
            if (
                pkt.application_protocol == "DNS"
                and pkt.dns_query_name
                and client
                and pkt.epoch_time > 0
                and not is_infrastructure_name(pkt.dns_query_name)
            ):
                base_domain = compute_base_domain(pkt.dns_query_name.lower())
                buckets[(client, base_domain)][pkt.dns_is_response].append(pkt)

        for (client, base_domain), (queries, responses) in buckets.items():
            # Yanıt, sorgunun adını tekrarlar; ikisini saymak trafiği iki kat
            # gösterir. Yanıtlar yalnızca sorgular yakalanmamışsa kullanılır.
            dns_pkts = sorted(queries or responses, key=lambda p: p.epoch_time)
            if len(dns_pkts) < query_threshold:
                continue

            suspicious = [p for p in dns_pkts if p.dns_query_type in suspicious_qtypes]
            carriers = [
                p for p in dns_pkts
                if p.dns_query_type in suspicious_qtypes
                or len(p.dns_query_name or "") - len(base_domain) - 1
                >= config.DNS_TUNNEL_MIN_SUBDOMAIN_LENGTH
            ]
            windows = [
                (carriers[left:right], ThreatSeverity.CRITICAL)
                for left, right, _names in slide_distinct_windows(
                    carriers, time_window, query_threshold, lambda p: (p.dns_query_name or "").lower()
                )
            ] or [
                (suspicious[left:right], ThreatSeverity.HIGH)
                for left, right in slide_count_windows(suspicious, time_window, query_threshold)
            ]

            for window_pkts, severity in windows:
                count = len(window_pkts)
                names = list({(p.dns_query_name or "").lower(): p.dns_query_name for p in window_pkts}.values())
                suspicious_count = sum(p.dns_query_type in suspicious_qtypes for p in window_pkts)
                first_seen = window_pkts[0].epoch_time
                findings.append(
                    ThreatFinding(
                        rule_id="SEC-DNS-TUNNEL-001",
                        title="Şüpheli DNS Tünelleme Tespiti",
                        severity=severity,
                        description=(
                            f"{client} adresi {base_domain} alan adı için {time_window} saniyede "
                            f"{count} adet veri taşıyabilecek DNS sorgusu yaptı "
                            f"({len(names)} farklı ad, şüpheli tip sayısı: {suspicious_count})."
                        ),
                        evidence={
                            "base_domain": base_domain,
                            "query_count": count,
                            "distinct_query_count": len(names),
                            "suspicious_qtype_count": suspicious_count,
                            "time_window_seconds": time_window,
                            "first_seen_epoch": first_seen,
                            "last_seen_epoch": window_pkts[-1].epoch_time,
                            "sampled_queries": names[:5],
                        },
                        source=client,
                        destination=None,
                        timestamp=first_seen,
                    )
                )

        logger.info("DNS Tunneling kuralı tamamlandı. %d bulgu üretildi.", len(findings))
        return findings

    def _detect_long_domains(self, ctx: DetectionContext) -> list[ThreatFinding]:
        """Aşırı uzun alan adı (Long Domain) sorgularını tespit eder."""
        logger.info("Long Domain kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        long_domains_evidence: list[dict[str, float | str | int | None]] = []

        for domain, domain_pkts in ctx.query_domains.items():
            if len(domain) > config.LONG_DOMAIN_LENGTH:
                first_pkt = earliest_packet(domain_pkts)
                long_domains_evidence.append({
                    # Gruplama küçük harfle yapılır, kanıt capture'daki haliyle yazılır.
                    "domain": first_pkt.dns_query_name,
                    "length": len(domain),
                    "src_ip": dns_client(first_pkt) or "UNKNOWN",
                    "timestamp": first_pkt.epoch_time,
                })

        if long_domains_evidence:
            first_seen = first_valid_time(long_domains_evidence)
            finding = ThreatFinding(
                rule_id="SEC-LONG-DOMAIN-001",
                title="Anormal Uzunlukta Alan Adı Sorguları Tespiti",
                severity=ThreatSeverity.LOW,
                description=(
                    f"Aşırı uzun ({config.LONG_DOMAIN_LENGTH} karakter üzeri) "
                    f"toplam {len(long_domains_evidence)} farklı alan adı sorgulandı."
                ),
                evidence={
                    "total_long_domains": len(long_domains_evidence),
                    "domains": long_domains_evidence[:10],
                },
                source="VARIOUS",
                destination=None,
                timestamp=first_seen,
            )
            findings.append(finding)

        logger.info("Long Domain kuralı tamamlandı. %d bulgu üretildi.", len(findings))
        return findings

    def _detect_dga_domains(self, ctx: DetectionContext) -> list[ThreatFinding]:
        """Yüksek entropili DGA (Domain Generation Algorithm) alan adlarını tespit eder.

        Zararlı yazılım KAYDEDİLEBİLİR alan adını üretir, bu yüzden SEC-DGA-001
        ona bakar; yalnızca ilk etikete bakmak `www.<dga>.com` biçimini
        kaçırıyordu. Rastgele görünen ALT alan adları ise CDN ve bulut
        servislerinde olağandır (`d3a7k9....cloudfront.net`): SEC-DGA-002
        olarak, INFO önemle (risk puanı 0) ayrıca bildirilir. LOW verildiğinde
        gerçek ve temiz bir capture, iki CDN adı yüzünden TEMİZ'den DÜŞÜK'e
        çıkıyordu; veri taşıyan alt alanları zaten SEC-DNS-TUNNEL-001 yakalar.
        """
        logger.info("DGA Detection kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        generated: list[dict[str, float | str]] = []
        subdomains: list[dict[str, float | str]] = []

        for domain, domain_pkts in ctx.query_domains.items():
            base_label, *_ = compute_base_domain(domain).split(".")
            sub_labels = domain.removesuffix(compute_base_domain(domain)).split(".")
            if looks_generated(base_label):
                label, target = base_label, generated
            else:
                label = next((part for part in sub_labels if looks_generated(part)), "")
                target = subdomains
            if not label:
                continue

            first_pkt = earliest_packet(domain_pkts)
            target.append({
                "domain": first_pkt.dns_query_name or domain,
                "label": label,
                "entropy": round(shannon_entropy(label), 2),
                "src_ip": dns_client(first_pkt) or "UNKNOWN",
                "timestamp": first_pkt.epoch_time,
            })

        # Tek bir garip ad zayıf bir sinyaldir; DGA birden çok ad dener.
        generated_severity = (
            ThreatSeverity.HIGH
            if len(generated) >= config.DGA_HIGH_SEVERITY_DOMAIN_COUNT
            else ThreatSeverity.MEDIUM
        )
        for rule_id, title, severity, noun, evidence in (
            ("SEC-DGA-001", "Şüpheli DGA Alan Adı Tespiti", generated_severity, "alan adı", generated),
            (
                "SEC-DGA-002", "Rastgele Görünen Alt Alan Adları", ThreatSeverity.INFO,
                "alt alan adı (CDN/bulut servislerinde olağandır)", subdomains,
            ),
        ):
            if not evidence:
                continue
            findings.append(
                ThreatFinding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    description=(
                        f"Algoritmayla üretilmiş gibi görünen toplam {len(evidence)} adet "
                        f"{noun} tespit edildi."
                    ),
                    evidence={"total_dga_domains": len(evidence), "domains": evidence[:10]},
                    source="VARIOUS",
                    destination=None,
                    timestamp=first_valid_time(evidence),
                )
            )

        logger.info("DGA Detection kuralı tamamlandı. %d bulgu üretildi.", len(findings))
        return findings

    @staticmethod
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

    def _detect_exfiltration(self, ctx: DetectionContext) -> list[ThreatFinding]:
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
                private_egress[pair] = self._is_egress_traffic(*pair)
            if private_egress[pair]:
                pair_buckets[pair].append(pkt)
            elif pkt.is_ipv6 and self._is_inferred_ipv6_egress(pkt, initiators):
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
