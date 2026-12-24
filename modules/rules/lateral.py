# modules/rules/lateral.py
"""İç ağda yayılma kuralı: SEC-LATERAL-001."""
import logging
from collections import defaultdict

import config
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host, share_network
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)


def _is_internal_pair(src_ip: str, dst_ip: str) -> bool:
    """İki uç da içeride mi? Üniversite ağları gibi içeride genel adres kullanan ağlar da sayılır."""
    if not is_external_host(src_ip) and not is_external_host(dst_ip):
        return True
    return share_network(src_ip, dst_ip)


def detect_lateral_movement(ctx: DetectionContext) -> list[ThreatFinding]:
    """Kısa sürede çok sayıda iç makineye yönetim ya da dosya paylaşımı bağlantısı KURAN makineyi bulur.

    SEC-HOST-SWEEP-001'den FARKI: o kural yanıtsız hedefleri sayar. Çalınmış bir
    parolayla yayılan saldırganın bağlantıları ise kabul edilir ve orada görünmez.

    Sayılan HEDEFLERDİR: birçok istemcinin bağlandığı dosya sunucusu tek hedeftir
    ve alarm vermez. Yönetim ve yedekleme sunucusu aynı izi bırakır; bu yüzden
    önem MEDIUM'dur ve metin bunu söyler.
    """
    logger.info("İç ağda yayılma kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.LATERAL_TIME_WINDOW_SECONDS
    threshold = config.LATERAL_HOST_THRESHOLD

    clients: dict[str, list[Flow]] = defaultdict(list)
    for flow in ctx.flows:
        if flow.established and flow.dst_port in config.LATERAL_PORTS:
            clients[flow.src_ip].append(flow)

    for src_ip, attempts in clients.items():
        # Ağ karşılaştırması adres çözümler; bağlantı başına değil hedef başına yapılır.
        internal = {ip for ip in {flow.dst_ip for flow in attempts} if _is_internal_pair(src_ip, ip)}
        flows = [flow for flow in attempts if flow.dst_ip in internal]
        for left, right, hosts in slide_distinct_windows(flows, time_window, threshold, lambda flow: flow.dst_ip):
            window = flows[left:right]
            ports = sorted({flow.dst_port for flow in window})
            findings.append(
                ThreatFinding(
                    rule_id="SEC-LATERAL-001",
                    title="İç Ağda Yayılma Şüphesi",
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"{src_ip} adresi {time_window} saniye içinde {len(hosts)} farklı iç makineye uzak yönetim ya "
                        f"da dosya paylaşımı bağlantısı kurdu (port {', '.join(map(str, ports))}). Ele geçirilmiş bir "
                        "makineden iç ağa yayılma olabilir; yönetim ve yedekleme sunucuları da aynı izi bırakır."
                    ),
                    evidence={
                        "distinct_host_count": len(hosts),
                        "connection_count": len(window),
                        "sampled_ports": ports,
                        "time_window_seconds": time_window,
                        "first_seen_epoch": window[0].first_seen,
                        "last_seen_epoch": window[-1].first_seen,
                        "sampled_hosts": sorted(str(ip) for ip in hosts)[:10],
                    },
                    source=src_ip,
                    destination=None,
                    timestamp=window[0].first_seen,
                )
            )

    logger.info("İç ağda yayılma kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
