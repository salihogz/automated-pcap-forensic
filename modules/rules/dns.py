# modules/rules/dns.py
"""DNS kuralları: SEC-DNS-TUNNEL-001, SEC-LONG-DOMAIN-001, SEC-DGA-001 ve SEC-DGA-002."""
import logging
from collections import defaultdict

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host
from modules.rules.context import DetectionContext
from modules.rules.dns_names import (
    carries_encoded_data,
    compute_base_domain,
    dns_client,
    earliest_packet,
    first_valid_time,
    has_public_suffix_shape,
    is_address_lookup,
    is_digest_lookup,
    is_fake_reverse_name,
    is_infrastructure_name,
    is_registrable_name,
    is_scattered_data,
    is_weak_carrier,
    looks_generated,
    shannon_entropy,
)
from modules.rules.windows import slide_count_windows, slide_distinct_windows

logger = logging.getLogger(__name__)

# dnscat2, alan adı olmadan doğrudan kendi sunucusuna sorduğunda adın tamamı veridir.
_NO_DOMAIN = "(alan adsız)"
_WEAK_NOTE = (
    " Adların çoğu okunur sözcüklerden, IP adreslerinden ya da kısa parçalardan oluşuyor; müşteri başına alt alan "
    "veren servisler ve posta sunucusunun kara liste sorguları da böyle görünür."
)


def _single_or_various(clients: set[str]) -> str:
    """Tek istemci varsa adı, çoksa "VARIOUS"."""
    return next(iter(clients)) if len(clients) == 1 else "VARIOUS"


def _tunnel_base_domain(name: str) -> str:
    """Sorguların toplanacağı alan adı.

    Alan adsız kipte her adın son iki etiketi başkadır; her sorgu ayrı kovaya
    düşüyor ve dakikada 1200 sorguluk tünel bile görünmüyordu.
    """
    if is_registrable_name(name) and not has_public_suffix_shape(name):
        return _NO_DOMAIN
    return compute_base_domain(name)


def _is_exempt(packet: PacketInfo) -> bool:
    """Altyapı adı mı? Dış sunucuya sorulan `.local` adı değildir.

    `.local` yerel ağda çözülür; `<veri>.local` adlarını kendi sunucusuna gönderen
    bir tünel bu muafiyetin arkasına saklanıyordu.
    """
    if not is_infrastructure_name(packet.dns_query_name or ""):
        return False
    server = packet.src_ip if packet.dns_is_response else packet.dst_ip
    is_local_name = (packet.dns_query_name or "").lower().rstrip(".").endswith(".local")
    return not (is_local_name and server and is_external_host(server))


def _subdomain(packet: PacketInfo, base_domain: str) -> str:
    name = (packet.dns_query_name or "").lower().rstrip(".")
    return name if base_domain == _NO_DOMAIN else name.removesuffix(base_domain).rstrip(".")


def _collect_tunnel_queries(ctx: DetectionContext) -> dict[tuple[str, str], tuple[list[PacketInfo], list[PacketInfo]]]:
    """(istemci, kök alan adı) -> (sorgular, yanıtlar)."""
    buckets: dict[tuple[str, str], tuple[list[PacketInfo], list[PacketInfo]]] = defaultdict(
        lambda: ([], [])
    )
    for pkt in ctx.dns_packets:
        client = dns_client(pkt)
        if (
            pkt.application_protocol == "DNS"
            and pkt.dns_query_name
            and client
            and pkt.epoch_time > 0
            and not _is_exempt(pkt)
        ):
            base_domain = _tunnel_base_domain(pkt.dns_query_name.lower().rstrip("."))
            if base_domain in config.DNS_TUNNEL_PROVIDER_DOMAINS:
                continue
            buckets[(client, base_domain)][pkt.dns_is_response].append(pkt)
    return buckets


def _find_carriers(dns_pkts: list[PacketInfo], base_domain: str) -> tuple[list[PacketInfo], list[PacketInfo]]:
    """(veri taşıyabilecek adlar, bunlardan sıradan bir servisin kullanmadıkları)."""
    suspicious_qtypes = set(config.DNS_TUNNEL_SUSPICIOUS_QTYPES)
    carriers = [
        p for p in dns_pkts
        if p.dns_query_type in suspicious_qtypes or (
            len(sub := _subdomain(p, base_domain)) >= config.DNS_TUNNEL_MIN_SUBDOMAIN_LENGTH
            and (carries_encoded_data(sub) or is_scattered_data(sub) or is_fake_reverse_name(p.dns_query_name or ""))
        )
    ]
    # Zayıf adlar ayrı sayılır: aynı pencereye karışsalar gerçek bir Cobalt Strike tünelinin
    # CRITICAL bulgusunu LOW'a çekiyorlardı.
    strong = [
        p for p in carriers
        if is_fake_reverse_name(p.dns_query_name or "")
        or not is_weak_carrier(_subdomain(p, base_domain), p.dns_query_type in suspicious_qtypes)
    ]
    return carriers, strong


def _find_spread_tunnels(names: dict[str, list[tuple[PacketInfo, str]]]) -> list[ThreatFinding]:
    """Veriyi birçok alan adına bölen tünel: alan başına eşiğin altında, istemci başına üstünde.

    Yalnız adın kendisi veri taşıyorsa sayılır; TXT tipi tek başına yetmez (posta sunucusu her
    gönderen alan için TXT sorar). İçerik dağıtım ağlarının adları da kodlanmış göründüğünden
    eşik iki kattır ve önem LOW'dur.
    """
    findings = []
    window = config.DNS_TUNNEL_TIME_WINDOW_SECONDS
    for client, found in names.items():
        found.sort(key=lambda item: item[0].epoch_time)
        packets = [packet for packet, _domain in found]
        for left, right, distinct in slide_distinct_windows(
            packets, window, config.DNS_TUNNEL_SPREAD_QUERY_THRESHOLD, lambda p: (p.dns_query_name or "").lower()
        ):
            domains = sorted({domain for _packet, domain in found[left:right]})
            findings.append(ThreatFinding(
                rule_id="SEC-DNS-TUNNEL-001",
                title="Birçok Alana Yayılmış DNS Tünelleme Şüphesi",
                severity=ThreatSeverity.LOW,
                description=(
                    f"{client} adresi {window} saniyede {len(domains)} farklı alan adı altında veri taşıyabilecek "
                    f"{len(distinct)} farklı ad sordu; hiçbir alan tek başına eşiğe ulaşmadı. Veri birçok alana "
                    "bölünmüş olabilir; çok sayıda içerik dağıtım ağı kullanan siteler de böyle görünür."
                ),
                evidence={
                    "query_count": right - left,
                    "distinct_query_count": len(distinct),
                    "distinct_domain_count": len(domains),
                    "sampled_domains": domains[:10],
                    "time_window_seconds": window,
                    "first_seen_epoch": packets[left].epoch_time,
                    "last_seen_epoch": packets[right - 1].epoch_time,
                    "sampled_queries": [p.dns_query_name for p in packets[left:left + 5]],
                },
                source=client,
                destination=None,
                timestamp=packets[left].epoch_time,
            ))
    return findings


def _find_tunnel_windows(dns_pkts: list[PacketInfo], base_domain: str) -> list[tuple[list[PacketInfo], ThreatSeverity]]:
    """Veri taşıyan farklı adların, yoksa şüpheli tipteki sorguların eşiği aştığı pencereler."""
    threshold = config.DNS_TUNNEL_QUERY_COUNT_THRESHOLD
    suspicious_qtypes = set(config.DNS_TUNNEL_SUSPICIOUS_QTYPES)
    # Kara liste sorgusu da TXT'dir ama yanıtı komut değil, tek satırlık bir gerekçedir.
    suspicious = [
        p for p in dns_pkts
        if p.dns_query_type in suspicious_qtypes and not is_address_lookup(_subdomain(p, base_domain))
    ]
    carriers, strong = _find_carriers(dns_pkts, base_domain)

    def windows(pkts: list[PacketInfo], severity: ThreatSeverity) -> list[tuple[list[PacketInfo], ThreatSeverity]]:
        return [
            (pkts[left:right], severity)
            for left, right, _names in slide_distinct_windows(
                pkts, config.DNS_TUNNEL_TIME_WINDOW_SECONDS, threshold, lambda p: (p.dns_query_name or "").lower()
            )
        ]

    return windows(strong, ThreatSeverity.CRITICAL) or [
        (suspicious[left:right], ThreatSeverity.HIGH)
        for left, right in slide_count_windows(suspicious, config.DNS_TUNNEL_TIME_WINDOW_SECONDS, threshold)
    ] or windows(carriers, ThreatSeverity.LOW)


def detect_dns_tunneling(ctx: DetectionContext) -> list[ThreatFinding]:
    """DNS Tünelleme (DNS Tunneling) şüphesini tespit eder.

    Sorgu SAYISI tek başına tünelleme kanıtı değildir. Yalnız
    buna bakan kural `api.github.com`'u dakikada 30 kez soran bir istemciye
    CRITICAL veriyordu. Tünelin asıl imzası, verinin alt alan adında
    taşınmasıdır; önbelleğe takılmamak için her sorgu FARKLIDIR. Aranan:

    * CRITICAL: veri taşıyabilecek (uzun alt alanlı ya da TXT/NULL/CNAME
      tipinde) çok sayıda FARKLI ad. Uzunluk yetmez, kodlanmış bir parça
      aranır: EC2 adları ve IPv6 kara liste sorguları da uzundur.
    * LOW: adların hepsi tek bir dosya özeti taşıyorsa; antivirüsün bulut
      sorgusu ile 16 baytlık parçalara bölünmüş veri birbirinden ayrılamaz.
    * LOW: adların çoğu okunur sözcüklerden ya da ters yazılmış IP adresinden oluşuyorsa
      veya veri kısa etiketlere bölünmüş olabilirse; sıradan servisler de böyle sorar.
    * LOW: veri taşıyan adlar birçok alana bölünmüşse (`_find_spread_tunnels`).
    * HIGH: aynı ada yoğun TXT/NULL/CNAME sorgusu. Veri burada yanıtla iner
      (komuta-kontrol kanalı), ad değişmek zorunda değildir.
    """
    logger.info("DNS Tunneling kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    time_window = config.DNS_TUNNEL_TIME_WINDOW_SECONDS
    query_threshold = config.DNS_TUNNEL_QUERY_COUNT_THRESHOLD
    suspicious_qtypes = set(config.DNS_TUNNEL_SUSPICIOUS_QTYPES)
    spread: dict[str, list[tuple[PacketInfo, str]]] = defaultdict(list)

    for (client, base_domain), (queries, responses) in _collect_tunnel_queries(ctx).items():
        # Yanıt, sorgunun adını tekrarlar; ikisini saymak trafiği iki kat
        # gösterir. Yanıtlar yalnızca sorgular yakalanmamışsa kullanılır.
        dns_pkts = sorted(queries or responses, key=lambda p: p.epoch_time)
        windows = _find_tunnel_windows(dns_pkts, base_domain) if len(dns_pkts) >= query_threshold else []
        if not windows:
            spread[client] += [
                (p, base_domain) for p in _find_carriers(dns_pkts, base_domain)[1]
                if p.dns_query_type not in suspicious_qtypes
                or (carries_encoded_data(sub := _subdomain(p, base_domain))
                    and len(sub) >= config.DNS_TUNNEL_MIN_SUBDOMAIN_LENGTH)
            ]
        for window_pkts, severity in windows:
            count = len(window_pkts)
            names = list({(p.dns_query_name or "").lower(): p.dns_query_name for p in window_pkts}.values())
            suspicious_count = sum(p.dns_query_type in suspicious_qtypes for p in window_pkts)
            first_seen = window_pkts[0].epoch_time
            note = _WEAK_NOTE if severity == ThreatSeverity.LOW else ""
            if not suspicious_count and all(is_digest_lookup(_subdomain(p, base_domain)) for p in window_pkts):
                severity = ThreatSeverity.LOW
            findings.append(
                ThreatFinding(
                    rule_id="SEC-DNS-TUNNEL-001",
                    title="Şüpheli DNS Tünelleme Tespiti",
                    severity=severity,
                    description=(
                        f"{client} adresi {base_domain} alan adı için {time_window} saniyede "
                        f"{count} adet veri taşıyabilecek DNS sorgusu yaptı "
                        f"({len(names)} farklı ad, şüpheli tip sayısı: {suspicious_count}).{note}"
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

    findings += _find_spread_tunnels(spread)
    logger.info("DNS Tunneling kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings


def detect_long_domains(ctx: DetectionContext) -> list[ThreatFinding]:
    """Aşırı uzun alan adı (Long Domain) sorgularını tespit eder."""
    logger.info("Long Domain kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    long_domains_evidence: list[dict[str, float | str | int | None]] = []
    clients: set[str] = set()

    for domain, domain_pkts in ctx.query_domains.items():
        if len(domain) > config.LONG_DOMAIN_LENGTH:
            first_pkt = earliest_packet(domain_pkts)
            clients |= {dns_client(p) or "UNKNOWN" for p in domain_pkts}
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
            source=_single_or_various(clients),
            destination=None,
            timestamp=first_seen,
        )
        findings.append(finding)

    logger.info("Long Domain kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings


def detect_dga_domains(ctx: DetectionContext) -> list[ThreatFinding]:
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
    clients: dict[int, set[str]] = defaultdict(set)

    for domain, domain_pkts in ctx.query_domains.items():
        base_label, *_ = compute_base_domain(domain).split(".")
        sub_labels = domain.removesuffix(compute_base_domain(domain)).split(".")
        if not is_registrable_name(compute_base_domain(domain)):
            continue
        if looks_generated(base_label):
            label, target = base_label, generated
        else:
            label = next((part for part in sub_labels if looks_generated(part)), "")
            target = subdomains
        if not label:
            continue

        first_pkt = earliest_packet(domain_pkts)
        clients[id(target)] |= {dns_client(p) or "UNKNOWN" for p in domain_pkts}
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
                source=_single_or_various(clients[id(evidence)]),
                destination=None,
                timestamp=first_valid_time(evidence),
            )
        )

    logger.info("DGA Detection kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
