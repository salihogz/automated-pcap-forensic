# modules/rules/peer_to_peer.py
"""Eşler arası (P2P) UDP trafiği kuralı: SEC-P2P-001."""
import logging
from collections import defaultdict
from typing import Final

import config
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

_MAX_SAMPLES: Final[int] = 10


def _collect_peer_flows(flows: list[Flow]) -> dict[str, list[Flow]]:
    """Kaynak IP -> dış adreslere kendi başlattığı UDP konuşmaları (zaman sırasında).

    Hizmet veren bir sunucu, uzun süre susan istemcisine yeniden yazdığında akış
    sunucudan başlamış görünür. O istemci sunucunun aynı portunu daha önce
    kendisi aradıysa konuşma sayılmaz; yoksa kalabalık bir oyun ya da VPN
    sunucusu yüzlerce "eş" arıyor sanılırdı.
    """
    peers: dict[str, list[Flow]] = defaultdict(list)
    contacted_services: set[tuple[str, str, int]] = set()
    for flow in flows:
        # Kaynak port da denetlenir: kayıt konuşmanın ortasında başlamışsa ilk
        # görülen paket DNS ya da QUIC sunucusunun yanıtı olabilir.
        if flow.protocol != "UDP" or {flow.src_port, flow.dst_port} & set(config.P2P_IGNORED_PORTS):
            continue
        contacted_services.add((flow.src_ip, flow.dst_ip, flow.dst_port))
        if (flow.dst_ip, flow.src_ip, flow.src_port) not in contacted_services and is_external_host(flow.dst_ip):
            peers[flow.src_ip].append(flow)
    return peers


def detect_peer_to_peer(ctx: DetectionContext) -> list[ThreatFinding]:
    """Kısa sürede çok sayıda farklı dış adresle UDP konuşan makineyi tespit eder.

    P2P botnet'in merkezi bir yönetim sunucusu yoktur; bulaşan makine eski bir eş
    listesindeki adresleri tek tek arar. Bu yüzden eşlerin portları dağınıktır ve
    bir kısmı artık yanıt vermez.

    BitTorrent aynı izi bırakır ve başlıklardan ayırt edilemez. Önem bu yüzden
    LOW'dur ve metin zararlı yazılım olduğunu öne sürmez.
    """
    logger.info("P2P trafiği kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.P2P_TIME_WINDOW_SECONDS

    for src_ip, flows in _collect_peer_flows(ctx.flows).items():
        for left, right, hosts in slide_distinct_windows(
            flows, time_window, config.P2P_HOST_THRESHOLD, lambda flow: flow.dst_ip
        ):
            window = flows[left:right]
            # Tek portta çok adres, P2P değil UDP taraması ya da sunucu listesi sorgusudur.
            ports = {flow.dst_port for flow in window}
            if len(ports) < config.P2P_PORT_THRESHOLD:
                continue
            # Kaydın başında zaten süren konuşmalarda başlatan bilinemez; kalabalık
            # bir sunucunun istemcileri eş gibi görünür ama neredeyse hepsi yanıt verir.
            unanswered = len(hosts - {flow.dst_ip for flow in window if flow.received_packets})
            if unanswered < len(hosts) * config.P2P_MIN_UNANSWERED_RATIO:
                continue
            findings.append(
                ThreatFinding(
                    rule_id="SEC-P2P-001",
                    title="Eşler Arası (P2P) Trafik Tespiti",
                    severity=ThreatSeverity.LOW,
                    description=(
                        f"{src_ip}, {time_window} saniye içinde {len(hosts)} farklı dış adresle UDP üzerinden "
                        f"konuşmaya çalıştı; {unanswered} adres yanıt vermedi. P2P botnet bulaşması olabilir. "
                        "BitTorrent gibi dosya paylaşım programları da aynı izi bırakır; ikisi ağ kaydından "
                        "ayırt edilemez, makinede böyle bir program olup olmadığı kontrol edilmelidir."
                    ),
                    evidence={
                        "distinct_host_count": len(hosts),
                        "unanswered_host_count": unanswered,
                        "distinct_port_count": len(ports),
                        "connection_count": len(window),
                        "time_window_seconds": time_window,
                        "first_seen_epoch": window[0].first_seen,
                        "last_seen_epoch": window[-1].first_seen,
                        "sampled_hosts": sorted(hosts)[:_MAX_SAMPLES],
                        "sampled_ports": sorted(ports)[:_MAX_SAMPLES],
                    },
                    source=src_ip,
                    destination=None,
                    timestamp=window[0].first_seen,
                )
            )

    logger.info("P2P trafiği kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
