# modules/rules/name_poisoning.py
"""LLMNR/NetBIOS ad zehirleme kuralı: SEC-LLMNR-POISON-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Final

import config
from modules.app_layer.dns_header import DnsHeader
from modules.app_layer.nbns import NbnsMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

_LLMNR_PORT: Final[int] = 5355
_NETBIOS_NAME_LENGTH: Final[int] = 15
_MAX_NAME_IN_EVIDENCE: Final[int] = 80


@dataclass(frozen=True, slots=True)
class _Claim:
    """Bir makinenin "bu ad şu adreste" demesi."""

    epoch_time: float  # kayan pencere yardımcıları olayın zamanını bu adla okur
    responder: str
    victim: str
    protocol: str
    name: str
    answer_ip: str

    @property
    def name_key(self) -> str:
        # Aynı makine LLMNR'da tam, NetBIOS'ta 15 karaktere kesilmiş adını söyler.
        return self.name[:_NETBIOS_NAME_LENGTH]


def _read_claim(packet: PacketInfo) -> _Claim | None:
    """LLMNR ya da NetBIOS ad yanıtı; başka her şeyde None."""
    message = packet.app
    if isinstance(message, NbnsMessage):
        protocol, name = "NetBIOS", message.name
    # mDNS aynı sınıfı kullanır ama orada tek cihazın çok ad duyurması olağandır.
    elif isinstance(message, DnsHeader) and packet.src_port == _LLMNR_PORT:
        protocol, name = "LLMNR", message.question_name or message.answer_name
    else:
        return None
    if not (message.is_response and message.answer_ips and name and packet.src_ip and packet.dst_ip):
        return None
    if packet.epoch_time <= 0:
        return None
    return _Claim(
        packet.epoch_time, packet.src_ip, packet.dst_ip, protocol, name.lower().rstrip("."), message.answer_ips[0]
    )


def detect_name_poisoning(ctx: DetectionContext) -> list[ThreatFinding]:
    """Birbirinden farklı çok sayıda ada aynı adresi veren makineyi bulur.

    LLMNR ve NetBIOS'ta soruyu yalnız adın sahibi yanıtlar; sıradan bir makinenin
    birkaç adı vardır (bilgisayar adı, çalışma grubu). Zehirleyen araç ise yanlış
    yazılmış paylaşım adları dahil sorulan HER adı üstlenir ve kurbanın parola
    özetini toplar.

    Yanıtlar yalnız yanıtlayana göre gruplansaydı, yüzlerce makinenin adresini
    bildiren WINS sunucusu da bulgu üretirdi; o her ada BAŞKA adres verir.
    """
    logger.info("Ad zehirleme kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.NAME_POISON_TIME_WINDOW_SECONDS
    threshold = config.NAME_POISON_NAME_THRESHOLD

    claims: dict[tuple[str, str], list[_Claim]] = defaultdict(list)
    for packet in ctx.packets:
        if packet.app is not None and (claim := _read_claim(packet)):
            claims[(claim.responder, claim.answer_ip)].append(claim)

    for (responder, answer_ip), events in claims.items():
        if len(events) < threshold:
            continue
        events.sort(key=lambda claim: claim.epoch_time)
        for left, right, names in slide_distinct_windows(events, time_window, threshold, lambda claim: claim.name_key):
            window = events[left:right]
            victims = {claim.victim for claim in window}
            target = "kendi adresini" if answer_ip == responder else f"{answer_ip} adresini"
            findings.append(
                ThreatFinding(
                    rule_id="SEC-LLMNR-POISON-001",
                    title="Yerel Ad Zehirleme (LLMNR/NetBIOS)",
                    severity=ThreatSeverity.HIGH,
                    description=(
                        f"{responder} adresi yerel ağda sorulan {len(names)} farklı adın hepsine {target} vererek "
                        f"{len(victims)} makineyi yanıtladı. Bir makinenin bu kadar adı olması beklenmez; araya "
                        "girip parola özeti toplayan araçlar böyle davranır."
                    ),
                    evidence={
                        "claimed_name_count": len(names),
                        "reply_packet_count": len(window),
                        "victim_count": len(victims),
                        "answer_ip": answer_ip,
                        "name_protocols": sorted({claim.protocol for claim in window}),
                        "time_window_seconds": time_window,
                        "first_seen_epoch": window[0].epoch_time,
                        "last_seen_epoch": window[-1].epoch_time,
                        "sampled_names": sorted({claim.name[:_MAX_NAME_IN_EVIDENCE] for claim in window})[:10],
                        "sampled_hosts": sorted(victims)[:10],
                    },
                    source=responder,
                    destination=next(iter(victims)) if len(victims) == 1 else None,
                    timestamp=window[0].epoch_time,
                )
            )

    logger.info("Ad zehirleme kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
