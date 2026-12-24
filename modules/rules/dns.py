# modules/rules/dns.py
"""DNS kuralları: SEC-DNS-TUNNEL-001, SEC-LONG-DOMAIN-001, SEC-DGA-001 ve SEC-DGA-002."""
import logging
from collections import defaultdict

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.dns_names import (
    compute_base_domain,
    dns_client,
    earliest_packet,
    first_valid_time,
    is_infrastructure_name,
    is_registrable_name,
    looks_generated,
    shannon_entropy,
)
from modules.rules.windows import slide_count_windows, slide_distinct_windows

logger = logging.getLogger(__name__)


def detect_dns_tunneling(ctx: DetectionContext) -> list[ThreatFinding]:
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


def detect_long_domains(ctx: DetectionContext) -> list[ThreatFinding]:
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
