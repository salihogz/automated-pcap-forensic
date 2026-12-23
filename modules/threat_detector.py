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
from modules.rules.failed_connections import detect_failed_tcp_connections, detect_host_sweep
from modules.rules.floods import detect_icmp_flood, detect_syn_flood
from modules.rules.port_scans import detect_port_scan, detect_syn_scan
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

        findings.extend(detect_port_scan(ctx))
        findings.extend(detect_syn_scan(ctx))
        findings.extend(detect_syn_flood(ctx))
        findings.extend(detect_icmp_flood(ctx))
        findings.extend(detect_failed_tcp_connections(ctx))
        findings.extend(detect_host_sweep(ctx))
        findings.extend(self._detect_dns_tunneling(ctx))
        findings.extend(self._detect_long_domains(ctx))
        findings.extend(self._detect_dga_domains(ctx))
        findings.extend(self._detect_exfiltration(ctx))

        logger.info("Tehdit tespiti tamamlandı. Toplam %d bulgu üretildi.", len(findings))
        return findings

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
