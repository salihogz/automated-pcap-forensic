# modules/rules/smb_legacy.py
"""Eski SMB sürümü kuralı: SEC-SMBV1-001."""
import logging
from dataclasses import dataclass, field
from typing import Final

from modules.app_layer.smb import SmbCommand, SmbMessage
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)

_SMB_PORTS: Final[frozenset[int]] = frozenset({139, 445})
_SAMPLE_SIZE: Final[int] = 10


@dataclass(slots=True)
class _Usage:
    """Bir sunucunun SMBv1 konuştuğu ya da bir istemcinin onu teklif ettiği görüşmeler."""

    peers: set[str] = field(default_factory=set)
    first_seen: float = float("inf")
    last_seen: float = 0.0
    only_smb1: bool = False

    def add(self, peer: str, epoch_time: float) -> None:
        self.peers.add(peer)
        self.first_seen = min(self.first_seen, epoch_time)
        self.last_seen = max(self.last_seen, epoch_time)


def _speaks_smb1(command: SmbCommand) -> bool:
    """Sunucunun bu yanıtı SMBv1'i kabul ettiğini gösteriyor mu?

    Pazarlık yanıtında hiçbir lehçe seçilmemiş olabilir. Pazarlıktan sonraki bir komuta
    verilen olumlu yanıt, kayıt bağlantının ortasında başlasa da kabulü kanıtlar.
    """
    return bool(command.dialect) if command.name == "NEGOTIATE" else not command.failed


def _collect(ctx: DetectionContext) -> tuple[dict[str, _Usage], dict[str, _Usage]]:
    """(SMBv1'i kabul eden sunucular, onu teklif eden istemciler)."""
    servers: dict[str, _Usage] = {}
    offers: dict[str, _Usage] = {}
    for packet in ctx.app_packets:
        if not isinstance(packet.app, SmbMessage) or packet.epoch_time <= 0 or not packet.src_ip or not packet.dst_ip:
            continue
        for command in packet.app.commands:
            if command.version != 1:
                continue
            if command.is_response:
                if packet.src_port in _SMB_PORTS and _speaks_smb1(command):
                    servers.setdefault(packet.src_ip, _Usage()).add(packet.dst_ip, packet.epoch_time)
            elif command.name == "NEGOTIATE" and packet.dst_port in _SMB_PORTS:
                # SMB2 bilen istemci de ilk mesajı SMBv1 biçiminde gönderip iki sürümü birlikte sunabilir.
                newer = [dialect for dialect in command.dialects if dialect.startswith("SMB 2")]
                if len(newer) < len(command.dialects):
                    offer = offers.setdefault(packet.src_ip, _Usage())
                    offer.add(packet.dst_ip, packet.epoch_time)
                    offer.only_smb1 |= not newer
    return servers, offers


def _server_finding(server: str, usage: _Usage) -> ThreatFinding:
    return ThreatFinding(
        rule_id="SEC-SMBV1-001",
        title="SMBv1 Kullanan Sunucu",
        # Zayıflık bildirimidir, saldırı değil: sıradan bir kurum ağında da çıkar (n50).
        severity=ThreatSeverity.LOW,
        description=(
            f"{server} adresindeki dosya paylaşımı {len(usage.peers)} istemciyle SMBv1 konuştu. Bu eski sürüm "
            "WannaCry ve NotPetya'nın yayıldığı açıkları taşır ve trafiği korumaz. Bu bir saldırı kanıtı değil, "
            "kapatılması gereken bir zayıflıktır; eski yazıcı, NAS ve tarayıcılar hâlâ bu sürüme bağımlı olabilir."
        ),
        evidence={
            "smb1_client_count": len(usage.peers),
            "sampled_hosts": sorted(usage.peers)[:_SAMPLE_SIZE],
            "first_seen_epoch": usage.first_seen,
            "last_seen_epoch": usage.last_seen,
        },
        source=server,
        timestamp=usage.first_seen,
    )


def _offer_finding(offers: dict[str, _Usage]) -> ThreatFinding:
    """Kabul edilmeyen teklifler tek bulguda toplanır: zarar yoktur, yalnız ayar eskidir."""
    only_smb1 = sum(usage.only_smb1 for usage in offers.values())
    first_seen = min(usage.first_seen for usage in offers.values())
    return ThreatFinding(
        rule_id="SEC-SMBV1-001",
        title="SMBv1 Teklif Eden İstemciler",
        severity=ThreatSeverity.LOW if only_smb1 else ThreatSeverity.INFO,
        description=(
            f"{len(offers)} istemci SMBv1 teklif etti ama kayıtta bunu kabul eden bir sunucu görülmedi. "
            f"Bunların {only_smb1} tanesi yalnız SMBv1 sundu: çok eski bir sistem ya da SMBv1 açığı arayan "
            "bir araç olabilir. Diğerleri yeni sürümü de sunuyor, yalnız eski desteği açık."
        ),
        evidence={
            "distinct_source_count": len(offers),
            "smb1_only_client_count": only_smb1,
            "sampled_sources": sorted(offers)[:_SAMPLE_SIZE],
            "first_seen_epoch": first_seen,
            "last_seen_epoch": max(usage.last_seen for usage in offers.values()),
        },
        source=next(iter(offers)) if len(offers) == 1 else "VARIOUS",
        timestamp=first_seen,
    )


def detect_smb1(ctx: DetectionContext) -> list[ThreatFinding]:
    """SMBv1'i kabul eden sunucuları ve yalnız teklif edilip kabul edilmeyen durumları bildirir.

    İkisi ayrıdır: teklif istemcinin ayarını, seçim gerçekten kullanılan sürümü gösterir.
    """
    logger.info("SMBv1 kuralı çalıştırılıyor...")
    servers, offers = _collect(ctx)
    findings = [_server_finding(server, usage) for server, usage in servers.items()]

    # Teklifi bir sunucuda kabul edilen istemci o sunucunun bulgusunda zaten yazıyor.
    accepted = {client for usage in servers.values() for client in usage.peers}
    refused = {client: usage for client, usage in offers.items() if client not in accepted}
    if refused:
        findings.append(_offer_finding(refused))

    logger.info("SMBv1 kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
