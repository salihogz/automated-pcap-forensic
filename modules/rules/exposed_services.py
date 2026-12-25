# modules/rules/exposed_services.py
"""Dışarıya açık servis kuralları: SEC-EXPOSED-DB-001 ve SEC-EXPOSED-REMOTE-001."""
import logging
from collections import defaultdict
from typing import Final

import config
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow

logger = logging.getLogger(__name__)

# VLAN etiketli Ethernet, seçenekli IPv4 (IPv6 daha kısa) ve seçenekli TCP başlığı; daha uzunu veri taşır.
_LONGEST_HEADERS: Final[int] = 14 + 8 + 60 + 60

_SERVICE_NAMES: Final[dict[int, str]] = {
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 5984: "CouchDB", 6379: "Redis",
    9042: "Cassandra", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
    139: "SMB", 445: "SMB", 3389: "RDP", 5900: "VNC", 5901: "VNC", 5985: "WinRM", 5986: "WinRM",
}


def _inbound_connections(
    ctx: DetectionContext, ports: tuple[int, ...], *, client_must_send: bool
) -> dict[tuple[str, str], list[Flow]]:
    """Dış adresten iç makineye kurulmuş ve servisin veriyle yanıt verdiği bağlantılar.

    HEDEF ÖZEL ADRES OLMALIDIR. İçeride genel adres kullanan kurumda (CTU-13)
    hedefin içeride mi dışarıda mı olduğu başlıklardan anlaşılmaz: `share_network`
    yalnız iki ucun komşu olduğunu söyler. "Komşu değilse dışarıdan gelmiştir"
    varsayımı, internetteki bir sunucuya bağlanan istemciyi de alarma çevirirdi.

    `established` yalnız SYN'i görülen bağlantıda True olur; ortasından
    yakalanan ve yönü tahmin edilen bağlantı böylece kendiliğinden elenir.
    """
    candidates = [
        flow for flow in ctx.flows
        if flow.established and flow.dst_port in ports
        and is_external_host(flow.src_ip) and not is_external_host(flow.dst_ip)
    ]
    connections: dict[tuple[str, str], list[Flow]] = defaultdict(list)
    if not candidates:
        return connections

    # Veri taşındığı PSH bayrağından anlaşılır. Bayt toplamı yetmez: birkaç
    # baytlık bir komut, TCP seçeneklerinin boy farkı içinde kaybolur. PSH
    # aranmasaydı el sıkışıp kapatan tarama (nmap -sT) açık servis kullanımı
    # sayılırdı. PSH koymayan istemci uzun paketinden tanınır.
    senders = {
        (packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)
        for packet in ctx.packets
        if packet.transport_protocol == "TCP"
        and ("P" in (packet.tcp_flags or "") or packet.length > _LONGEST_HEADERS)
        and (packet.src_port in ports or packet.dst_port in ports)
    }
    for flow in candidates:
        client, server = (flow.src_ip, flow.src_port), (flow.dst_ip, flow.dst_port)
        if (*server, *client) in senders and (not client_must_send or (*client, *server) in senders):
            connections[flow.src_ip, flow.dst_ip].append(flow)
    return connections


def _evidence(flows: list[Flow]) -> dict[str, object]:
    return {
        "connection_count": len(flows),
        "sampled_ports": sorted({flow.dst_port for flow in flows}),
        "total_bytes": sum(flow.sent_bytes + flow.received_bytes for flow in flows),
        "service_sent_bytes": sum(flow.received_bytes for flow in flows),
        "first_seen_epoch": flows[0].first_seen,
        "last_seen_epoch": max(flow.last_seen for flow in flows),
    }


def _service_list(flows: list[Flow]) -> str:
    return ", ".join(
        f"{_SERVICE_NAMES.get(port, 'servis')} (port {port})" for port in sorted({flow.dst_port for flow in flows})
    )


def detect_exposed_database(ctx: DetectionContext) -> list[ThreatFinding]:
    """İnternetten iç ağdaki bir veritabanına kurulan ve yanıt alan bağlantıyı tespit eder.

    Tek bağlantı yeterlidir: veritabanının internete yanıt vermesi, arkasında
    saldırı olmasa da bir yapılandırma hatasıdır. Önem bu yüzden HIGH'dır.
    Oturumun açılıp açılmadığı başlıklardan bilinemez, metin bunu söyler.

    İstemcinin veri göndermesi aranmaz: MySQL bağlanan herkese kendini önce tanıtır.
    """
    logger.info("Dışarıya açık veritabanı kuralı çalıştırılıyor...")
    findings = [
        ThreatFinding(
            rule_id="SEC-EXPOSED-DB-001",
            title="Dışarıya Açık Veritabanı Tespiti",
            severity=ThreatSeverity.HIGH,
            description=(
                f"Dış adres {src_ip}, iç ağdaki {dst_ip} makinesinin veritabanı servisine bağlandı ve yanıt aldı: "
                f"{_service_list(flows)}. Veritabanı internetten erişilebilir durumda; oturum açılıp açılmadığı "
                "ağ kaydından anlaşılamaz."
            ),
            evidence=_evidence(flows),
            source=src_ip,
            destination=dst_ip,
            timestamp=flows[0].first_seen,
        )
        for (src_ip, dst_ip), flows in _inbound_connections(
            ctx, config.EXPOSED_DATABASE_PORTS, client_must_send=False
        ).items()
    ]
    logger.info("Dışarıya açık veritabanı kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings


def detect_exposed_remote_access(ctx: DetectionContext) -> list[ThreatFinding]:
    """İnternetten iç ağdaki bir uzak erişim servisiyle yapılan iki yönlü görüşmeyi tespit eder.

    Önem MEDIUM'dur: uzaktan çalışan bir yönetici de aynı izi bırakır.

    SEC-LOGIN-BURST-001'den FARKI: o kural bağlantı SAYISINA bakar ve kaynağın
    içeride mi dışarıda mı olduğunu ayırmaz; ele geçirilmiş bir parolayla
    kurulan tek bağlantıyı görmez.
    """
    logger.info("Dışarıya açık uzak erişim kuralı çalıştırılıyor...")
    findings = [
        ThreatFinding(
            rule_id="SEC-EXPOSED-REMOTE-001",
            title="Dışarıya Açık Uzak Erişim Tespiti",
            severity=ThreatSeverity.MEDIUM,
            description=(
                f"Dış adres {src_ip}, iç ağdaki {dst_ip} makinesinin uzak erişim servisiyle iki yönlü veri "
                f"alışverişi yaptı: {_service_list(flows)}. Servis internetten erişilebilir durumda; bağlantının "
                "yetkili olup olmadığı ağ kaydından anlaşılamaz."
            ),
            evidence=_evidence(flows),
            source=src_ip,
            destination=dst_ip,
            timestamp=flows[0].first_seen,
        )
        for (src_ip, dst_ip), flows in _inbound_connections(
            ctx, config.EXPOSED_REMOTE_PORTS, client_must_send=True
        ).items()
    ]
    logger.info("Dışarıya açık uzak erişim kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
