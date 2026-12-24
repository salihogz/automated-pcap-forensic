# modules/rules/spam.py
"""Spam gönderen makine kuralı: SEC-SPAM-001."""
import logging
from collections import defaultdict
from typing import Final

import config
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host, share_network
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

# Sunucular arası posta aktarımı. 465 ve 587 bilerek yoktur: onlar sıradan bir
# posta istemcisinin kendi sağlayıcısına bağlandığı portlardır.
_SMTP_PORT: Final[int] = 25


def detect_spam_sender(ctx: DetectionContext) -> list[ThreatFinding]:
    """Kısa sürede çok sayıda farklı dış posta sunucusuna bağlanmayı deneyen makineyi bulur.

    Bağlantının KURULMASI şart değildir: ağların çoğu 25. portu dışarıya kapatır,
    spam botu yine de denemeyi sürdürür (CTU-13 Neris ve Donbot kayıtlarında
    denemelerin hiçbiri kurulmuyor).

    Meşru bir posta sunucusu da aynı izi bırakır ve paket başlıklarından ayırt
    edilemez; bu yüzden önem MEDIUM'dur ve metin bunu söyler.
    """
    logger.info("Spam gönderimi kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.SPAM_TIME_WINDOW_SECONDS
    threshold = config.SPAM_SERVER_THRESHOLD

    senders: dict[str, list[Flow]] = defaultdict(list)
    for flow in ctx.flows:
        # SYN'i görülmeyen akışta başlatan taraf tahmindir: dışarıya yanıt veren
        # posta sunucusu gönderen sanılabilirdi. UDP akışında bu alan hep False'tur.
        if flow.dst_port == _SMTP_PORT and flow.saw_start and is_external_host(flow.dst_ip):
            senders[flow.src_ip].append(flow)

    for src_ip, attempts in senders.items():
        # Ağ karşılaştırması adres çözümler; sahte kaynaklı bir flood'da her
        # kaynak için yapılmasın diye eşiği aşamayacak olanlar önce elenir.
        if len(attempts) < threshold:
            continue
        neighbours = {ip for ip in {flow.dst_ip for flow in attempts} if share_network(src_ip, ip)}
        flows = [flow for flow in attempts if flow.dst_ip not in neighbours]
        for left, right, servers in slide_distinct_windows(flows, time_window, threshold, lambda flow: flow.dst_ip):
            window = flows[left:right]
            findings.append(
                ThreatFinding(
                    rule_id="SEC-SPAM-001",
                    title="Spam Gönderimi Şüphesi",
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"{src_ip} adresi {time_window} saniye içinde {len(servers)} farklı dış sunucunun posta "
                        f"portuna (25) bağlanmayı denedi. Bu bir posta sunucusu değilse makine spam gönderen bir "
                        "zararlı yazılım taşıyor olabilir; meşru bir posta sunucusu da aynı izi bırakır."
                    ),
                    evidence={
                        "distinct_host_count": len(servers),
                        "connection_count": len(window),
                        "established_count": sum(flow.established for flow in window),
                        "target_port": _SMTP_PORT,
                        "time_window_seconds": time_window,
                        "first_seen_epoch": window[0].first_seen,
                        "last_seen_epoch": window[-1].first_seen,
                        "sampled_hosts": sorted(str(ip) for ip in servers)[:10],
                    },
                    source=src_ip,
                    destination=None,
                    timestamp=window[0].first_seen,
                )
            )

    logger.info("Spam gönderimi kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
