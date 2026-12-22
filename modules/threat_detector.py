# modules/threat_detector.py
"""
Automated PCAP Forensic Analysis Tool - Threat Detector Engine
Kural tabanlı tehdit tespit motoru.
"""

import ipaddress
import logging
import math
import re
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Callable, Hashable, Iterable, Iterator
from itertools import pairwise
from typing import Any

import config
from modules.models import GeneralStatistics, PacketInfo, ThreatFinding, ThreatSeverity

logger = logging.getLogger(__name__)

type Endpoint = tuple[str, int]
type ConnectionKey = tuple[Endpoint, Endpoint]

_VOWELS = frozenset("aeiouy")
# Doğal dilde başka bir sessizle yan yana nadiren gelen harfler.
_RARE_CONSONANTS = frozenset("jqxzvw")

# Ters DNS (in-addr.arpa / ip6.arpa) adında bulunması normal olan etiketler:
# sekizli ve RFC 2317 aralıkları ("0-25"), IPv6 yarım baytı ("f") ve DNS-SD gezinme
# adları ("lb._dns-sd._udp"). Başka bir etiket, bölgenin veri taşımak için
# kötüye kullanıldığını gösterebilir ve muaf TUTULMAZ.
_REVERSE_LABEL = re.compile(r"^(?:\d{1,3}(?:[-/]\d{1,3})?|[0-9a-f]|_[a-z-]{1,15}|[a-z]{1,2})$")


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

        # Long-domain ve DGA kurallarının ikisi de "sorgulanan alan adı ->
        # paketler" haritasına ihtiyaç duyar. Harita burada BİR KEZ kurulup
        # ikisine de verilir; daha önce her kural haritayı kendisi kuruyor,
        # yani paket listesi üzerinde iki tam geçiş yapılıp aynı içerikte iki
        # sözlük birden bellekte tutuluyordu.
        query_domains = self._collect_unique_query_domains(packet_list)

        # Akışı kimin başlattığı ve hangi SYN'lerin yanıtsız kaldığı da aynı
        # gerekçeyle bir kez hesaplanıp kurallar arasında paylaşılır.
        initiators = self._collect_flow_initiators(packet_list)
        failed_syns = self._collect_failed_syns(packet_list)

        findings.extend(self._detect_port_scan(packet_list, initiators))
        findings.extend(self._detect_syn_scan(packet_list))
        findings.extend(self._detect_syn_flood(packet_list))
        findings.extend(self._detect_icmp_flood(packet_list))
        findings.extend(self._detect_failed_tcp_connections(packet_list, failed_syns))
        findings.extend(self._detect_host_sweep(packet_list, failed_syns))
        findings.extend(self._detect_dns_tunneling(packet_list))
        findings.extend(self._detect_long_domains(packet_list, query_domains))
        findings.extend(self._detect_dga_domains(packet_list, query_domains))
        findings.extend(self._detect_exfiltration(packet_list, initiators))

        logger.info("Tehdit tespiti tamamlandı. Toplam %d bulgu üretildi.", len(findings))
        return findings

    @staticmethod
    def _is_valid_transport_packet(packet: PacketInfo) -> bool:
        """Taşıma katmanı tespiti (Port Scan vb.) için paketin uygunluğunu kontrol eder."""
        if packet.src_ip is None or packet.dst_ip is None:
            return False
        if packet.dst_port is None or packet.dst_port <= 0:
            return False
        if packet.epoch_time is None or packet.epoch_time <= 0:
            return False
        return packet.transport_protocol in ("TCP", "UDP")

    @staticmethod
    def _is_initial_syn(packet: PacketInfo) -> bool:
        """Paket, TCP el sıkışmasının ilk adımı (SYN, ACK'siz) mı?

        `tcp_flags == "S"` karşılaştırması YETMEZ: ECN pazarlığı yapan istemciler
        (macOS/iOS varsayılanı) SYN'i ECE+CWR ile gönderir ve bayraklar "SEC"
        olur. Bu SYN'ler SYN kurallarının tümüne görünmezdi; saldırgan iki bit
        ekleyerek flood tespitini atlatabiliyordu.
        """
        flags = packet.tcp_flags or ""
        return packet.transport_protocol == "TCP" and "S" in flags and not set("ARF") & set(flags)

    @classmethod
    def _collect_flow_initiators(cls, packets: list[PacketInfo]) -> dict[ConnectionKey, Endpoint]:
        """Bağlantı anahtarı -> akışı BAŞLATAN uç nokta haritası üretir.

        İlk görülen paketin kaynağı başlatan sayılır; tek istisna SYN-ACK'tir
        (yakalama el sıkışmanın ortasında başlamışsa ilk paket yanıt olabilir).
        """
        initiators: dict[ConnectionKey, Endpoint] = {}
        for packet in packets:
            if packet.transport_protocol not in ("TCP", "UDP") or packet.dst_port is None:
                continue
            key = cls._connection_key(packet)
            if key not in initiators:
                flags = packet.tcp_flags or ""
                source = (packet.src_ip or "", packet.src_port or 0)
                target = (packet.dst_ip or "", packet.dst_port)
                initiators[key] = target if "S" in flags and "A" in flags else source
        return initiators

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
    def _shannon_entropy(text: str) -> float:
        """Verilen metnin Shannon entropisini hesaplar."""
        if not text:
            return 0.0
        length = len(text)
        counts: dict[str, int] = defaultdict(int)
        for char in text:
            counts[char] += 1
        entropy = 0.0
        for count in counts.values():
            p = count / length
            entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def _compute_base_domain(query_name: str) -> str:
        """Bir DNS sorgu adından, gruplama için kullanılacak "temel alan adı"nı çıkarır.

        Naif yaklaşım sondan iki etiketi alır (`"sub.evil.com"` -> `"evil.com"`),
        ancak çok parçalı public suffix'lere sahip alan adlarında
        (`"sub.firma.com.tr"`, `"sub.firma.co.uk"`) bu, suffix'in kendisini
        ("com.tr", "co.uk") temel alan adı sanar; bunun sonucunda birbiriyle
        hiçbir ilgisi olmayan şirketlerin ".com.tr"/".co.uk" trafiği aynı
        (src_ip, base_domain) kovasında toplanır — hem yanlış-pozitif
        SEC-DNS-TUNNEL-001 bulgularına hem de bulgudaki `base_domain` kanıt
        alanının anlamsız bir suffix'e (ör. gerçek saldırgan alan adı yerine
        "com.tr") işaret etmesine yol açar.

        `config.DNS_TUNNEL_MULTI_LABEL_SUFFIXES` tam bir Public Suffix List
        (PSL) değildir — offline çalışma gereksinimi nedeniyle internetten
        PSL çekmek yerine en yaygın çok parçalı suffix'leri kapsayan küçük,
        statik bir tablo kullanılır. Tabloda olmayan bir suffix ile
        karşılaşılırsa eski (sondan-iki-etiket) davranışa sessizce geri döner.
        """
        parts = query_name.split(".")
        if len(parts) < 2:
            return query_name

        last_two = ".".join(parts[-2:])
        if len(parts) >= 3 and last_two in config.DNS_TUNNEL_MULTI_LABEL_SUFFIXES:
            return ".".join(parts[-3:])
        return last_two

    @staticmethod
    def _earliest_packet(packets: list[PacketInfo]) -> PacketInfo:
        """Listedeki en erken paketi döndürür; BOZUK zaman damgalarını atlar.

        Parser, okunamayan bir zaman damgasını `epoch_time=0.0` sentinel'i ile
        işaretleyip paketi listede tutar (bkz. parser._parse_single_packet).
        Düz bir `min(..., key=epoch_time)` bu sentinel'i her zaman "en erken"
        seçer; sonuçta bulgunun `timestamp` alanı ve kanıttaki "İlk Görülme"
        değeri raporda 1970-01-01 olarak görünür — capture'ın gerçek zamanıyla
        hiç ilgisi olmayan bir tarih. statistics.py aynı sentinel'i zaman bazlı
        hesaplardan zaten dışlıyor; bu yardımcı, aynı korumayı DNS tabanlı
        kurallara (long-domain, DGA) taşır.

        Hiç geçerli zamanlı paket yoksa elde olan en iyi veriye düşülür:
        bulgu üretilmemesindense 0.0 zamanlı bulgu üretmek yeğdir (kanıt kaybı
        olmaz, kural sessizce kaybolmaz).
        """
        valid = [p for p in packets if p.epoch_time > 0]
        return min(valid or packets, key=lambda p: p.epoch_time)

    @staticmethod
    def _first_valid_time(records: Iterable[dict[str, Any]]) -> float:
        """Kanıt kayıtlarındaki en erken zaman; bozuk (0.0) damgaları atlar (bkz. `_earliest_packet`)."""
        times = [float(record["timestamp"]) for record in records]
        return min([t for t in times if t > 0] or times)

    @staticmethod
    def _collect_unique_query_domains(packets: list[PacketInfo]) -> dict[str, list[PacketInfo]]:
        """Sorgulanan domain adlarına göre paketleri gruplar."""
        domains_map: dict[str, list[PacketInfo]] = defaultdict(list)
        for pkt in packets:
            # DNS büyük/küçük harfe duyarsızdır ve bazı çözümleyiciler harfleri
            # bilerek karıştırır (0x20 kodlaması). İndirgenmezse aynı ad onlarca
            # ayrı alan adı sayılır, karışık harfler entropiyi de şişirir.
            if pkt.dns_query_name and not ThreatDetector._is_infrastructure_name(pkt.dns_query_name):
                domains_map[pkt.dns_query_name.lower()].append(pkt)
        return domains_map

    @staticmethod
    def _is_infrastructure_name(name: str) -> bool:
        """Ad, ağın kendi işleyişine ait mi (mDNS `.local` ya da geçerli bir ters DNS adı)?

        Bu adlar doğaları gereği uzun ve çok sayıdadır: bir ip6.arpa adı 72
        karakterdir, bir log sunucusu saniyede onlarca PTR sorar. `.local`
        yerel ağdan çıkmadığı için dışarı veri taşıyamaz.
        """
        labels = name.lower().rstrip(".").split(".")
        if labels[-1] == "local":
            return True
        if labels[-2:] in (["in-addr", "arpa"], ["ip6", "arpa"]):
            return all(_REVERSE_LABEL.match(label) for label in labels[:-2])
        return False

    @staticmethod
    def _dns_client(packet: PacketInfo) -> str | None:
        """Sorguyu yapan istemci: yanıt paketinde kaynak değil HEDEF adrestir."""
        return packet.dst_ip if packet.dns_is_response else packet.src_ip

    @staticmethod
    def _looks_generated(label: str) -> bool:
        """Etiket, bir algoritma tarafından üretilmiş gibi mi görünüyor?

        Entropi TEK BAŞINA yetmez: kısa metinde yalnızca "harfler tekrar
        etmiyor" demektir ve "stackoverflow" (3,55) DGA sayılıyordu. Ek olarak
        doğal dilde görülmeyen bir yapı aranır. Ölçüm (20.000 birleşik kelime):
        yanlış pozitif %13,9'dan %0,9'a indi; 16 karakterlik rastgele adlarda
        yakalama harf+rakam için %97, onaltılık için %85, yalnız harf için %48
        (yalnız entropiyle bu da en fazla %54'tü).
        """
        if len(label) < config.DGA_MIN_LABEL_LENGTH or label.startswith("xn--"):
            return False  # Punycode kodlaması her zaman rastgele görünür

        entropy = ThreatDetector._shannon_entropy(label)
        pairs = list(pairwise(label))
        digit_switches = sum(
            a.isalnum() and b.isalnum() and a.isdigit() != b.isdigit() for a, b in pairs
        )
        # Onaltılık alfabe yalnızca 16 simgelidir; entropisi harflerinkinden düşük kalır.
        if digit_switches >= config.DGA_MIN_DIGIT_SWITCHES and entropy >= config.DGA_MIXED_ENTROPY_THRESHOLD:
            return True
        if entropy < config.DGA_ENTROPY_THRESHOLD:
            return False

        letters = [c for c in label if c.isalpha()]
        vowel_ratio = sum(c in _VOWELS for c in letters) / len(letters) if letters else 0.0
        longest_consonants = max(len(run) for run in re.split(r"[aeiouy\W\d_]", label))
        rare_pairs = sum(
            a.isalpha() and b.isalpha() and not {a, b} & _VOWELS and bool({a, b} & _RARE_CONSONANTS)
            for a, b in pairs
        )
        return (
            vowel_ratio < config.DGA_MAX_VOWEL_RATIO
            or longest_consonants >= config.DGA_MIN_CONSONANT_RUN
            or rare_pairs >= config.DGA_MIN_RARE_PAIRS
        )

    @staticmethod
    def _slide_count_windows(
        sorted_pkts: list[PacketInfo],
        time_window: int,
        threshold: float,
        weight_fn: Callable[[PacketInfo], float] | None = None,
    ) -> Iterator[tuple[int, int]]:
        """Zamana göre sıralı bir paket listesi üzerinde kayan pencere
        taraması yapar; pencere içindeki toplam AĞIRLIK eşiği karşılarsa
        yarı-açık `[left, right)` indeks aralığını üretir (`sorted_pkts[left:right]`).

        `weight_fn` her paketin pencere toplamına ne kadar katkı yapacağını
        belirler; varsayılan `None` her paketi 1 olarak sayar (saf paket-sayım
        taraması — ICMP flood, SYN flood, failed-TCP ve DNS tunneling bu
        şekilde kullanır).
        Exfiltration kuralı `weight_fn=lambda p: p.length` geçerek AYNI
        pencereleme mekanizmasını byte-toplamı taraması için yeniden kullanır
        (bkz. `_detect_exfiltration`) — mantığı iki kez yazmamak için.

        `right` işaretçisi tüm tarama boyunca yalnızca ileri gider ve hiçbir
        `left` adımında `left`'e sıfırlanmaz; bu yüzden toplam maliyet
        O(N)'dir. (ICMP flood, SYN flood, failed-TCP, DNS tunneling kuralları
        arasında paylaşılan bu döngünün eski, her-`left`-adımında-pencereyi-baştan-
        tarayan hali, tek bir zaman penceresinde binlerce paketin biriktiği
        yoğun trafikte O(N * pencere_boyutu)'ya -pratikte O(N^2)'ye-
        yaklaşıyordu.)
        """
        weight = weight_fn or (lambda _pkt: 1)
        left = 0
        right = 0
        n = len(sorted_pkts)
        window_weight = 0.0

        while left < n:
            window_end = sorted_pkts[left].epoch_time + time_window
            right = max(right, left)
            while right < n and sorted_pkts[right].epoch_time < window_end:
                window_weight += weight(sorted_pkts[right])
                right += 1

            if window_weight >= threshold:
                yield left, right
                for i in range(left, right):
                    window_weight -= weight(sorted_pkts[i])
                left = right
            else:
                window_weight -= weight(sorted_pkts[left])
                left += 1

    @staticmethod
    def _slide_distinct_windows(
        sorted_pkts: list[PacketInfo],
        time_window: int,
        threshold: int,
        key_fn: Callable[[PacketInfo], Hashable],
    ) -> Iterator[tuple[int, int, set[Hashable]]]:
        """`_slide_count_windows`'un FARKLI DEĞER sayan karşılığı.

        Eşiği karşılayan her pencere için `(left, right, farklı_değerler)` üretir.
        `right` yalnızca ileri gider, bu yüzden maliyet O(N)'dir. Aynı olay için
        çakışan bulgular üretilmesin diye pencere bulunduktan sonra atlanır.
        """
        counts: dict[Hashable, int] = defaultdict(int)
        left = right = 0
        n = len(sorted_pkts)
        while left < n:
            window_end = sorted_pkts[left].epoch_time + time_window
            while right < n and sorted_pkts[right].epoch_time < window_end:
                counts[key_fn(sorted_pkts[right])] += 1
                right += 1

            if len(counts) >= threshold:
                yield left, right, set(counts)
                counts.clear()
                left = right
                continue

            key = key_fn(sorted_pkts[left])
            counts[key] -= 1
            if not counts[key]:
                del counts[key]
            left += 1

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

        for left, right, distinct_ports in ThreatDetector._slide_distinct_windows(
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

    def _detect_port_scan(
        self,
        packets: list[PacketInfo],
        initiators: dict[ConnectionKey, Endpoint] | None = None,
    ) -> list[ThreatFinding]:
        """Aynı kaynak IP'nin aynı hedefe kısa sürede çok sayıda farklı portla erişimini tespit eder.

        Yalnızca akışı BAŞLATAN tarafın paketleri sayılır. Port numarasına bakan
        `_is_probable_response_packet` tek başına yetmez: NAT ve eski Windows
        istemcileri 32768'in altındaki portları kullanır ve böyle 15 istemciye
        yanıt veren sıradan bir web sunucusu port tarayıcı görünüyordu.
        """
        if initiators is None:
            initiators = self._collect_flow_initiators(packets)
        logger.info("Port Scan kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        time_window = config.PORT_SCAN_TIME_WINDOW_SECONDS
        port_threshold = config.PORT_SCAN_PORT_THRESHOLD

        # (src_ip, dst_ip) -> list[PacketInfo]
        pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)

        for pkt in packets:
            if (
                self._is_valid_transport_packet(pkt)
                and not self._is_probable_response_packet(pkt)
                and initiators[self._connection_key(pkt)] == (pkt.src_ip, pkt.src_port or 0)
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

    def _detect_syn_scan(self, packets: list[PacketInfo]) -> list[ThreatFinding]:
        """SYN taraması (Stealth Scan) tespiti yapar."""
        logger.info("SYN Scan kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        time_window = config.SYN_SCAN_TIME_WINDOW_SECONDS
        port_threshold = config.SYN_SCAN_PORT_THRESHOLD

        pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)

        for pkt in packets:
            if self._is_valid_transport_packet(pkt) and self._is_initial_syn(pkt):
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

    def _detect_syn_flood(self, packets: list[PacketInfo]) -> list[ThreatFinding]:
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

        for pkt in packets:
            if (
                self._is_initial_syn(pkt)
                and pkt.dst_ip
                and pkt.dst_port
                and pkt.epoch_time > 0
            ):
                target_buckets[(pkt.dst_ip, pkt.dst_port)].append(pkt)

        for (dst_ip, dst_port), syn_pkts in target_buckets.items():
            if len(syn_pkts) < threshold:
                continue

            sorted_pkts = sorted(syn_pkts, key=lambda p: p.epoch_time)

            for left, right in self._slide_count_windows(sorted_pkts, time_window, threshold):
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

    def _detect_icmp_flood(self, packets: list[PacketInfo]) -> list[ThreatFinding]:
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

        for pkt in packets:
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

            for left, right in self._slide_count_windows(sorted_pkts, time_window, threshold):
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

    @staticmethod
    def _connection_key(
        packet: PacketInfo,
    ) -> ConnectionKey:
        """Bir TCP paketini, YÖNDEN BAĞIMSIZ bir bağlantı kimliğine indirger.

        Aynı bağlantının iki yönü (istemci->sunucu SYN ve sunucu->istemci
        SYN-ACK) aynı anahtarı üretmelidir; aksi halde bir SYN'in yanıtlanıp
        yanıtlanmadığı anlaşılamaz. İki uç nokta sıralanarak kanonik hale
        getirilir, böylece yön bilgisi anahtardan düşer.

        `or ""` / `or 0`: None uç nokta değerleri karşılaştırmada TypeError
        fırlatırdı. TCP paketlerinde portlar pratikte hep doludur; bu yalnızca
        bozuk/kısmi bir pakette kuralın çökmemesini garanti eder.
        """
        endpoint_a = (packet.src_ip or "", packet.src_port or 0)
        endpoint_b = (packet.dst_ip or "", packet.dst_port or 0)
        return (endpoint_a, endpoint_b) if endpoint_a <= endpoint_b else (endpoint_b, endpoint_a)

    @classmethod
    def _collect_syn_ack_times(
        cls, packets: list[PacketInfo]
    ) -> dict[ConnectionKey, list[float]]:
        """Bağlantı anahtarı -> SYN-ACK zamanları (artan sırada) haritası üretir.

        Küme değil ZAMAN LİSTESİ tutulur, çünkü "bu bağlantı yanıtlandı mı"
        sorusu zamandan bağımsız sorulamaz: ephemeral portlar çekirdek
        tarafından geri dönüşüme sokulduğu için aynı 4'lü capture içinde
        birden çok kez, farklı sonuçlarla görülebilir (bkz.
        `config.FAILED_TCP_HANDSHAKE_TIMEOUT_SECONDS`).

        SYN-ACK ya da SYN'i izleyen ilk ACK "başarılı yanıt" sayılır. ACK, tek
        yönlü capture'lar içindir (yalnızca giden trafiği gören bir TAP):
        SYN-ACK orada hiç görünmez ama istemcinin ACK'i bağlantının kurulduğunu
        kanıtlar. Yalnızca İLK ACK tutulur, böylece bellek paket sayısıyla değil
        bağlantı sayısıyla büyür. RST ile reddedilen bir
        bağlantı bilinçli olarak BAŞARISIZ kabul edilir: port taramasının
        tipik imzası tam olarak budur (SYN -> RST) ve analistin görmek
        isteyeceği şey de odur.
        """
        syn_ack_times: dict[ConnectionKey, list[float]] = defaultdict(list)
        awaiting_answer: set[ConnectionKey] = set()
        for packet in packets:
            if packet.transport_protocol != "TCP":
                continue
            flags = packet.tcp_flags or ""
            if cls._is_initial_syn(packet):
                awaiting_answer.add(cls._connection_key(packet))
            elif "A" in flags and "R" not in flags:
                key = cls._connection_key(packet)
                if "S" in flags or key in awaiting_answer:
                    syn_ack_times[key].append(packet.epoch_time)
                    awaiting_answer.discard(key)

        for times in syn_ack_times.values():
            times.sort()
        return syn_ack_times

    @staticmethod
    def _is_answered_within_timeout(
        syn_time: float, syn_ack_times: list[float], timeout: int
    ) -> bool:
        """SYN'den SONRA ve zaman aşımı içinde bir SYN-ACK var mı?

        `bisect_left` ile O(log n): bir 4'lü için yüzlerce SYN-ACK
        birikebileceğinden (uzun capture'larda port yeniden kullanımı) doğrusal
        arama, kuralın tamamını ikinci dereceden maliyete taşırdı.
        """
        index = bisect_left(syn_ack_times, syn_time)
        return index < len(syn_ack_times) and syn_ack_times[index] <= syn_time + timeout

    @classmethod
    def _collect_failed_syns(cls, packets: list[PacketInfo]) -> list[PacketInfo]:
        """Yanıtsız kalan her bağlantı denemesi için EN ERKEN SYN'i döndürür."""
        # Yanıt zamanları, IP ÇİFTİ KOVALARINDAN BAĞIMSIZ olarak, tüm paketler
        # üzerinden tek bir geçişte toplanır.
        #
        # NEDEN BÖYLE OLMAK ZORUNDA: Bir SYN istemciden sunucuya, ona karşılık
        # gelen SYN-ACK ise sunucudan istemciye gider. Kovalar (src_ip, dst_ip)
        # ile anahtarlandığı için bu iki paket FARKLI kovalara düşer; SYN-ACK
        # aranırken yalnızca SYN'in kendi kovasına bakmak, orada hiçbir zaman
        # SYN-ACK bulunmaması demekti. Sonuç: her SYN "yanıtsız" sayılıyordu ve
        # kural, aynı hedefe 60 saniyede 20+ bağlantı açan HERHANGİ bir istemci
        # için (sıradan bir tarayıcı, yedekleme istemcisi, API çağrısı yapan bir
        # servis) MEDIUM bulgu üretiyordu. Doğrulandı: 25 paket alışverişi tam
        # ve başarılı el sıkışma "25 adet başarısız TCP bağlantı denemesi"
        # olarak raporlanıyordu.
        syn_ack_times = cls._collect_syn_ack_times(packets)
        handshake_timeout = config.FAILED_TCP_HANDSHAKE_TIMEOUT_SECONDS

        # BAĞLANTI BAŞINA TEK KAYIT: TCP, yanıt alamadığı bir SYN'i aynı
        # 4'lü üzerinden defalarca yeniden gönderir (Linux varsayılanı
        # tcp_syn_retries=6 -> t=0,1,3,7,15,31,63 sn). Her retransmission
        # ayrı bir "deneme" sayılırsa TEK bir başarısız bağlantı 6-7 kez
        # sayılır: güvenlik duvarı tarafından sessizce düşürülen bir
        # servise 4 soket açan sıradan bir istemci, 24 paketle 20'lik eşiği
        # aşıp MEDIUM bulgu üretirdi. Bulgunun "24 adet başarısız bağlantı
        # denemesi" iddiası da gerçekle örtüşmezdi -- gerçek sayı 4'tü.
        # Bağlantı başına EN ERKEN SYN temsilci alınır.
        earliest_syns: dict[tuple[str, ConnectionKey], PacketInfo] = {}
        for pkt in packets:
            if not (
                cls._is_initial_syn(pkt)
                and pkt.src_ip
                and pkt.dst_ip
                and pkt.dst_port
                and pkt.epoch_time > 0
            ):
                continue
            key = cls._connection_key(pkt)
            if cls._is_answered_within_timeout(
                pkt.epoch_time, syn_ack_times.get(key, []), handshake_timeout
            ):
                continue
            existing = earliest_syns.get((pkt.src_ip, key))
            if existing is None or pkt.epoch_time < existing.epoch_time:
                earliest_syns[(pkt.src_ip, key)] = pkt
        return list(earliest_syns.values())

    def _detect_host_sweep(
        self, packets: list[PacketInfo], failed_syns: list[PacketInfo] | None = None
    ) -> list[ThreatFinding]:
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
        if failed_syns is None:
            failed_syns = self._collect_failed_syns(packets)

        buckets: dict[tuple[str, int], list[PacketInfo]] = defaultdict(list)
        for pkt in failed_syns:
            buckets[(pkt.src_ip, pkt.dst_port)].append(pkt)  # type: ignore[index]

        for (src_ip, dst_port), syns in buckets.items():
            sorted_pkts = sorted(syns, key=lambda p: p.epoch_time)
            for left, right, hosts in self._slide_distinct_windows(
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

    def _detect_failed_tcp_connections(
        self, packets: list[PacketInfo], failed_syns: list[PacketInfo] | None = None
    ) -> list[ThreatFinding]:
        """Yanıtlanmamış TCP bağlantı denemelerinin yoğunlaştığı pencereleri tespit eder.

        "Başarısız" tanımı: gönderilmiş bir SYN'e, `config.
        FAILED_TCP_HANDSHAKE_TIMEOUT_SECONDS` içinde karşılık gelen bir
        SYN-ACK ulaşmaması. RST ile reddedilenler de başarısız sayılır --
        SYN -> RST, port taramasının tipik imzasıdır.

        Sayılan birim PAKET DEĞİL BAĞLANTIDIR: yeniden gönderilen SYN'ler tek
        bir denemeye indirgenir (bkz. `_collect_failed_syns`).

        BİLİNEN KAPSAM SINIRI: hedefin YANIT VERDİĞİ hacimsel bir SYN flood bu
        kuralın kapsamına girmez -- her SYN yanıtlandığı için hiçbiri
        "başarısız" değildir. Bu senaryo `_detect_syn_flood` tarafından,
        kaynağa değil HEDEFE göre gruplanarak ayrıca ele alınır.

        Bir SYN ile ona ait SYN-ACK zıt yönlerde aktığı için eşleştirme,
        IP çifti kovalarından bağımsız, yön duyarsız bir bağlantı anahtarı
        üzerinden yapılır (bkz. `_connection_key`). Bu ayrımın atlanması
        kuralın en ciddi yanlış-pozitif kaynağıydı: SYN-ACK hiçbir zaman
        SYN'in kovasında olmadığı için her SYN yanıtsız sayılıyor ve aynı
        hedefe 60 saniyede 20+ bağlantı açan sıradan bir istemci (tarayıcı,
        yedekleme ajanı, API çağıran servis) MEDIUM bulgu üretiyordu.
        """
        logger.info("Failed TCP Connections kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        time_window = config.FAILED_TCP_TIME_WINDOW_SECONDS
        threshold = config.FAILED_TCP_ATTEMPT_THRESHOLD

        if failed_syns is None:
            failed_syns = self._collect_failed_syns(packets)

        # (src_ip, dst_ip) -> yanıtsız SYN'ler
        ip_pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)
        for pkt in failed_syns:
            ip_pair_buckets[(pkt.src_ip, pkt.dst_ip)].append(pkt)  # type: ignore[arg-type]

        for (src_ip, dst_ip), failed_syn_pkts in ip_pair_buckets.items():
            if len(failed_syn_pkts) < threshold:
                continue

            sorted_failed = sorted(failed_syn_pkts, key=lambda p: p.epoch_time)

            for left, right in self._slide_count_windows(sorted_failed, time_window, threshold):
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

    def _detect_dns_tunneling(self, packets: list[PacketInfo]) -> list[ThreatFinding]:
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
        for pkt in packets:
            client = self._dns_client(pkt)
            if (
                pkt.application_protocol == "DNS"
                and pkt.dns_query_name
                and client
                and pkt.epoch_time > 0
                and not self._is_infrastructure_name(pkt.dns_query_name)
            ):
                base_domain = self._compute_base_domain(pkt.dns_query_name.lower())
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
                for left, right, _names in self._slide_distinct_windows(
                    carriers, time_window, query_threshold, lambda p: (p.dns_query_name or "").lower()
                )
            ] or [
                (suspicious[left:right], ThreatSeverity.HIGH)
                for left, right in self._slide_count_windows(suspicious, time_window, query_threshold)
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

    def _detect_long_domains(
        self,
        packets: list[PacketInfo],
        query_domains: dict[str, list[PacketInfo]] | None = None,
    ) -> list[ThreatFinding]:
        """Aşırı uzun alan adı (Long Domain) sorgularını tespit eder.

        `query_domains` verilirse (bkz. `detect()`), alan adı haritası yeniden
        kurulmaz; DGA kuralıyla paylaşılan tek bir harita kullanılır.
        Verilmezse kural tek başına da çalışabilir.
        """
        logger.info("Long Domain kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        domains_map = (
            query_domains
            if query_domains is not None
            else self._collect_unique_query_domains(packets)
        )
        long_domains_evidence: list[dict[str, float | str | int | None]] = []

        for domain, domain_pkts in domains_map.items():
            if len(domain) > config.LONG_DOMAIN_LENGTH:
                first_pkt = self._earliest_packet(domain_pkts)
                long_domains_evidence.append({
                    # Gruplama küçük harfle yapılır, kanıt capture'daki haliyle yazılır.
                    "domain": first_pkt.dns_query_name,
                    "length": len(domain),
                    "src_ip": self._dns_client(first_pkt) or "UNKNOWN",
                    "timestamp": first_pkt.epoch_time,
                })

        if long_domains_evidence:
            first_seen = self._first_valid_time(long_domains_evidence)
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

    def _detect_dga_domains(
        self,
        packets: list[PacketInfo],
        query_domains: dict[str, list[PacketInfo]] | None = None,
    ) -> list[ThreatFinding]:
        """Yüksek entropili DGA (Domain Generation Algorithm) alan adlarını tespit eder.

        Zararlı yazılım KAYDEDİLEBİLİR alan adını üretir, bu yüzden SEC-DGA-001
        ona bakar; yalnızca ilk etikete bakmak `www.<dga>.com` biçimini
        kaçırıyordu. Rastgele görünen ALT alan adları ise CDN ve bulut
        servislerinde olağandır (`d3a7k9....cloudfront.net`): SEC-DGA-002
        olarak, INFO önemle (risk puanı 0) ayrıca bildirilir. LOW verildiğinde
        gerçek ve temiz bir capture, iki CDN adı yüzünden TEMİZ'den DÜŞÜK'e
        çıkıyordu; veri taşıyan alt alanları zaten SEC-DNS-TUNNEL-001 yakalar.

        `query_domains` için bkz. `_detect_long_domains` — iki kural aynı
        alan adı haritasını paylaşır.
        """
        logger.info("DGA Detection kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        domains_map = (
            query_domains
            if query_domains is not None
            else self._collect_unique_query_domains(packets)
        )
        generated: list[dict[str, float | str]] = []
        subdomains: list[dict[str, float | str]] = []

        for domain, domain_pkts in domains_map.items():
            base_label, *_ = self._compute_base_domain(domain).split(".")
            sub_labels = domain.removesuffix(self._compute_base_domain(domain)).split(".")
            if self._looks_generated(base_label):
                label, target = base_label, generated
            else:
                label = next((part for part in sub_labels if self._looks_generated(part)), "")
                target = subdomains
            if not label:
                continue

            first_pkt = self._earliest_packet(domain_pkts)
            target.append({
                "domain": first_pkt.dns_query_name or domain,
                "label": label,
                "entropy": round(self._shannon_entropy(label), 2),
                "src_ip": self._dns_client(first_pkt) or "UNKNOWN",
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
                    timestamp=self._first_valid_time(evidence),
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
        key = ThreatDetector._connection_key(packet)
        return initiators.get(key) == (packet.src_ip, packet.src_port or 0)

    def _detect_exfiltration(
        self,
        packets: list[PacketInfo],
        initiators: dict[ConnectionKey, Endpoint] | None = None,
    ) -> list[ThreatFinding]:
        """Zaman penceresi içinde aşırı dışa veri aktarımı (Data Exfiltration) durumlarını tespit eder.

        NOT: Önceki sürüm zaman penceresi kullanmıyordu; tüm capture boyunca
        biriken toplam byte doğrudan eşikle karşılaştırılıyordu. Bu, saatlerce
        süren bir capture'da tamamen sıradan bir indirme/video akışının bile
        (örn. birkaç saatte 60 MB'lık bir işletim sistemi güncellemesi) 10
        saniyede aynı hacmi bir C2'ye sızdıran bir saldırıyla AYNI CRITICAL
        skoru üretmesine yol açıyordu — hacim hiçbir zaman hıza/zamana göre
        değerlendirilmiyordu. Diğer kayan-pencere kurallarıyla (ICMP flood,
        failed-TCP, DNS tunneling) aynı `_slide_count_windows` mekanizması
        `weight_fn=lambda p: p.length` ile yeniden kullanılarak artık hacim,
        sabit bir `config.EXFILTRATION_TIME_WINDOW_SECONDS` penceresi
        İÇİNDE ölçülür; bu "kısa sürede yüksek hacim" olan gerçek sızdırma
        davranışını "yavaş ve sürekli" sıradan trafikten ayırır.
        """
        logger.info("Exfiltration kuralı çalıştırılıyor...")
        findings: list[ThreatFinding] = []

        time_window = config.EXFILTRATION_TIME_WINDOW_SECONDS
        threshold = config.EXFILTRATION_THRESHOLD

        if initiators is None:
            initiators = self._collect_flow_initiators(packets)

        # Yön kararı çift başına bir kez verilir; adresleri her paket için
        # yeniden ayrıştırmak milyonlarca pakette kuralın en pahalı adımıydı.
        private_egress: dict[tuple[str, str], bool] = {}
        inferred_pairs: set[tuple[str, str]] = set()

        # (src_ip, dst_ip) -> list[PacketInfo] (yalnızca egress trafiği)
        pair_buckets: dict[tuple[str, str], list[PacketInfo]] = defaultdict(list)

        for pkt in packets:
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

            for left, right in self._slide_count_windows(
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
