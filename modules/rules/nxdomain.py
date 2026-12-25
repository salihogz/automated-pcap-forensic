# modules/rules/nxdomain.py
"""Art arda "ad bulunamadı" yanıtı alan makine kuralı: SEC-NXDOMAIN-001."""
import logging
from bisect import bisect_left, bisect_right
from collections import defaultdict
from typing import Final

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.dns_names import compute_base_domain, is_infrastructure_name, is_registrable_name
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

_NO_ERROR: Final[int] = 0
_NAME_NOT_FOUND: Final[int] = 3
_MAX_NAME_IN_EVIDENCE: Final[int] = 80


def _registrable_base(name: str) -> str | None:
    """Adın kaydedilebilir temel alan adı; kurala girmeyecek adda None.

    Noktasız adlar burada elenir: Chromium, ağın yanıtları değiştirip
    değiştirmediğini anlamak için her açılışta rastgele tek etiketli adlar sorar.
    """
    lowered = name.lower().rstrip(".")
    if is_infrastructure_name(lowered):
        return None
    base = compute_base_domain(lowered)
    return base if is_registrable_name(base) else None


def detect_nxdomain_burst(ctx: DetectionContext) -> list[ThreatFinding]:
    """Kısa sürede çok sayıda farklı, var olmayan alan adı soran makineyi bulur.

    Alan adı üreten zararlı yazılım (DGA) listesindeki adların çoğunu kayıtsız
    bulur. Adların GÖRÜNÜŞÜNE bakan SEC-DGA-001 sözlük kelimelerinden üretilen
    adları göremez; burada ada değil sonuca bakılır.

    Sayılan şey tam ad değil TEMEL alan adıdır: işletim sistemi bulamadığı her adı
    bir de arama sonekiyle sorar (`x.sirket.com`, `y.sirket.com`) ve tam adlar
    sayılsaydı yanlış yapılandırılmış her makine bulgu üretirdi.
    """
    logger.info("Ad bulunamadı kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.NXDOMAIN_TIME_WINDOW_SECONDS
    threshold = config.NXDOMAIN_DOMAIN_THRESHOLD

    bases: dict[str, str | None] = {}
    missing: dict[str, list[PacketInfo]] = defaultdict(list)
    resolved: dict[str, list[PacketInfo]] = defaultdict(list)
    resolvers: set[str] = set()
    for packet in ctx.dns_packets:
        # Yalnız yanıtlar: "ad yok" bilgisi onlardadır ve istemci HEDEF adrestir.
        if not packet.dns_is_response or packet.epoch_time <= 0 or not packet.dst_ip or not packet.dns_query_name:
            continue
        if packet.src_ip:
            resolvers.add(packet.src_ip)
        if packet.dns_rcode not in (_NO_ERROR, _NAME_NOT_FOUND):
            continue
        name = packet.dns_query_name
        if name not in bases:
            bases[name] = _registrable_base(name)
        if bases[name]:
            target = missing if packet.dns_rcode == _NAME_NOT_FOUND else resolved
            target[packet.dst_ip].append(packet)

    def base_of(packet: PacketInfo) -> str | None:
        return bases[packet.dns_query_name or ""]

    for client, packets in missing.items():
        if len(packets) < threshold:
            continue
        packets.sort(key=lambda packet: packet.epoch_time)
        answered = sorted(resolved.get(client, ()), key=lambda packet: packet.epoch_time)
        for left, right, domains in slide_distinct_windows(packets, time_window, threshold, base_of):
            window = packets[left:right]
            first_seen, last_seen = window[0].epoch_time, window[-1].epoch_time
            start = bisect_left(answered, first_seen, key=lambda packet: packet.epoch_time)
            end = bisect_right(answered, last_seen, key=lambda packet: packet.epoch_time)
            resolved_domains = {base_of(packet) for packet in answered[start:end]} - domains
            # Reklam engelleyen DNS sunucusu engellediği ada "yok" diyebilir; o zaman
            # adların çoğu yine çözülür. Kendisi yanıt veren adres ise bir çözümleyicidir:
            # arkasındaki bütün istemcilerin hatası onda toplanır.
            is_resolver = client in resolvers
            is_weak = is_resolver or len(resolved_domains) > len(domains)
            note = (
                "Bu adres aynı zamanda DNS sunucusudur; sorguların asıl sahibi arkasındaki istemciler olabilir."
                if is_resolver else
                "Alan adı üreten bir zararlı yazılım bu izi bırakır; reklam engelleyen bir DNS sunucusu ya da "
                "toplu alan adı denetleyen bir araç da benzer görünür."
            )
            findings.append(
                ThreatFinding(
                    rule_id="SEC-NXDOMAIN-001",
                    title="Çok Sayıda Var Olmayan Alan Adı Sorgusu",
                    severity=ThreatSeverity.LOW if is_weak else ThreatSeverity.MEDIUM,
                    description=(
                        f"{client} adresi {time_window} saniye içinde {len(domains)} farklı alan adı için "
                        f"\"ad bulunamadı\" yanıtı aldı. {note}"
                    ),
                    evidence={
                        "missing_domain_count": len(domains),
                        "nxdomain_reply_count": len(window),
                        "resolved_domain_count": len(resolved_domains),
                        "time_window_seconds": time_window,
                        "first_seen_epoch": first_seen,
                        "last_seen_epoch": last_seen,
                        "sampled_queries": sorted(str(name)[:_MAX_NAME_IN_EVIDENCE] for name in domains)[:10],
                    },
                    source=client,
                    destination=None,
                    timestamp=first_seen,
                )
            )

    logger.info("Ad bulunamadı kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
