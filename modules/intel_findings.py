# modules/intel_findings.py
"""
Automated PCAP Forensic Analysis Tool - Threat Intelligence bulguları.

Risk seviyesi yalnızca `ThreatFinding` listesinden hesaplanır. TI sonuçları bu
listeye girmediği için rapor, üç sağlayıcının da "zararlı" dediği bir IP ile
konuşan bir capture'da en üstte "Risk Seviyesi: TEMİZ" yazabiliyordu.
"""
from collections.abc import Iterable

from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.reporter import _prepare_threat_intel_for_template
from modules.threat_intel import NormalizedIOCResult


def build_intel_findings(
    threat_intel: dict[str, list[NormalizedIOCResult]], packets: Iterable[PacketInfo]
) -> list[ThreatFinding]:
    """En az bir sağlayıcının zararlı dediği her IP için bir bulgu üretir.

    HIGH yalnızca en az İKİ sağlayıcı zararlı deyip hiçbiri karşı çıkmadığında
    verilir. Tek sağlayıcı ya da çelişki MEDIUM'dur: paylaşımlı barındırma ve
    CDN adreslerinde tek kaynaklı işaretleme olağandır.
    """
    flagged = {
        summary.ip: summary
        for summary in _prepare_threat_intel_for_template(threat_intel)
        if summary.malicious_providers
    }
    if not flagged:
        return []

    peers: dict[str, set[str]] = {ip: set() for ip in flagged}
    packet_counts = dict.fromkeys(flagged, 0)
    first_seen: dict[str, float] = {}
    for packet in packets:
        for ip, peer in ((packet.src_ip, packet.dst_ip), (packet.dst_ip, packet.src_ip)):
            if ip not in flagged:
                continue
            packet_counts[ip] += 1
            if peer:
                peers[ip].add(peer)
            if packet.epoch_time > 0:
                first_seen[ip] = min(first_seen.get(ip, packet.epoch_time), packet.epoch_time)

    findings: list[ThreatFinding] = []
    for ip, summary in flagged.items():
        unanimous = summary.malicious_providers == summary.answered_providers
        confirmed = unanimous and summary.malicious_providers >= 2
        findings.append(
            ThreatFinding(
                rule_id="SEC-INTEL-001",
                title="Zararlı Olarak Bilinen IP ile İletişim",
                severity=ThreatSeverity.HIGH if confirmed else ThreatSeverity.MEDIUM,
                description=f"{ip} adresiyle trafik görüldü. {summary.consensus_detail}",
                evidence={
                    "provider_verdicts": [
                        f"{r.source}: zararlı (ham skor: {r.raw_score})"
                        for r in summary.results
                        if r.is_malicious
                    ],
                    "packet_count": packet_counts[ip],
                    "contacted_by": sorted(peers[ip])[:10],
                },
                source=ip,
                destination=None,
                timestamp=first_seen.get(ip),
            )
        )
    return findings
