# modules/rules/web_tools.py
"""Web isteğinde kendini tanıtan saldırı/tarama aracı: SEC-WEB-TOOL-001."""
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Final

import config
from modules.app_layer.http import HttpMessage
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)

# Tek işi açık sömürmek, parola denemek ya da gizli sayfa aramak olan araçlar.
# "hydra" parantezle aranır: aynı adı taşıyan sıradan yazılımlar var (NZBHydra).
_ATTACK_TOOLS: Final[dict[str, str]] = {
    "sqlmap": "sqlmap", "havij": "Havij", "commix": "commix", "(hydra)": "Hydra", "nikto": "Nikto",
    "wpscan": "WPScan", "joomscan": "JoomScan", "gobuster": "gobuster", "dirbuster": "DirBuster",
    "feroxbuster": "feroxbuster", "wfuzz": "Wfuzz", "fuzz faster u fool": "ffuf", "w3af": "w3af",
}
# Envanter çıkaran ya da kurumların kendi ağında düzenli çalıştırdığı tarayıcılar.
_SCANNERS: Final[dict[str, str]] = {
    "nmap scripting engine": "Nmap", "masscan": "masscan", "zgrab": "ZGrab", "nuclei": "Nuclei",
    "whatweb": "WhatWeb", "nessus": "Nessus", "openvas": "OpenVAS", "acunetix": "Acunetix",
}
_TOOL_NAMES: Final[dict[str, str]] = _ATTACK_TOOLS | _SCANNERS
# Yalnız sabit kelimeler: geri izleme yok, süre metnin uzunluğuyla doğrusal. Harf sınırı,
# adın başka bir kelimenin içinde geçmesini eler.
_TOOL_PATTERN: Final = re.compile(
    "(?<![a-z])(?:" + "|".join(re.escape(word) for word in _TOOL_NAMES) + ")(?![a-z])", re.IGNORECASE
)


@dataclass(slots=True)
class _Activity:
    """Tek kaynağın (ya da birleştirilmiş dış kaynakların) araçlı istekleri."""

    sources: set[str] = field(default_factory=set)
    targets: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    tools: set[str] = field(default_factory=set)
    request_count: int = 0
    first_seen: float = float("inf")
    last_seen: float = 0.0

    def merge(self, other: _Activity) -> None:
        self.sources |= other.sources
        self.targets |= other.targets
        self.ports |= other.ports
        self.tools |= other.tools
        self.request_count += other.request_count
        self.first_seen = min(self.first_seen, other.first_seen)
        self.last_seen = max(self.last_seen, other.last_seen)


def _find_tool(user_agent: str) -> str | None:
    match = _TOOL_PATTERN.search(user_agent)
    return _TOOL_NAMES[match.group().lower()] if match else None


def _collect_activity(ctx: DetectionContext) -> dict[str, _Activity]:
    activities: dict[str, _Activity] = defaultdict(_Activity)
    known: dict[str, str | None] = {}
    for packet in ctx.app_packets:
        message = packet.app
        if (
            not isinstance(message, HttpMessage) or message.is_response or not message.user_agent
            or packet.epoch_time <= 0 or packet.src_ip is None or packet.dst_ip is None or packet.dst_port is None
        ):
            continue
        agent = message.user_agent
        if agent not in known:
            known[agent] = _find_tool(agent)
        if (tool := known[agent]) is None:
            continue
        activity = activities[packet.src_ip]
        activity.sources.add(packet.src_ip)
        activity.targets.add(packet.dst_ip)
        activity.ports.add(packet.dst_port)
        activity.tools.add(tool)
        activity.request_count += 1 + len(message.followers)
        activity.first_seen = min(activity.first_seen, packet.epoch_time)
        activity.last_seen = max(activity.last_seen, packet.epoch_time)
    return activities


def _merge_internet_noise(activities: dict[str, _Activity]) -> list[_Activity]:
    """İnternete açık bir sunucuyu her gün yüzlerce adres yoklar; hepsi ayrı bulgu olursa rapor okunmaz.

    İç kaynaklar birleştirilmez: ağın içindeki tek bir araç bile kendi başına bakılacak olaydır.
    """
    external = [activity for ip, activity in activities.items() if is_external_host(ip)]
    if len(external) <= config.WEB_TOOL_MAX_EXTERNAL_SOURCES:
        return list(activities.values())
    noise = _Activity()
    for activity in external:
        noise.merge(activity)
    return [*(activity for ip, activity in activities.items() if not is_external_host(ip)), noise]


def detect_web_tools(ctx: DetectionContext) -> list[ThreatFinding]:
    """User-Agent alanında bilinen bir saldırı ya da tarama aracının adını taşıyan istekleri bulur.

    Alan istemcinin kendi beyanıdır: adı olan isteği başkası taklit edebilir, adını gizleyen
    araç ise görünmez. Bu tek zayıf işaret yüzünden önem en çok MEDIUM, tarayıcılarda LOW'dur.
    """
    logger.info("Web saldırı aracı kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    attack_names = set(_ATTACK_TOOLS.values())

    for activity in sorted(_merge_internet_noise(_collect_activity(ctx)), key=lambda item: item.first_seen):
        tools = sorted(activity.tools)
        single_source = next(iter(activity.sources)) if len(activity.sources) == 1 else None
        who = f"{single_source} adresi" if single_source else f"{len(activity.sources)} farklı dış adres"
        findings.append(
            ThreatFinding(
                rule_id="SEC-WEB-TOOL-001",
                title="Web Saldırı/Tarama Aracı İzi",
                severity=ThreatSeverity.MEDIUM if activity.tools & attack_names else ThreatSeverity.LOW,
                description=(
                    f"{who}, {len(activity.targets)} web sunucusuna kendini {', '.join(tools)} olarak tanıtan "
                    f"{activity.request_count} istek gönderdi. Ad, isteği gönderenin beyanıdır ve kolayca "
                    "değiştirilebilir; yetkili bir güvenlik testi de aynı izi bırakır."
                ),
                evidence={
                    "tool_names": tools,
                    "request_count": activity.request_count,
                    "distinct_source_count": len(activity.sources),
                    "distinct_host_count": len(activity.targets),
                    "sampled_ports": sorted(activity.ports)[:10],
                    "first_seen_epoch": activity.first_seen,
                    "last_seen_epoch": activity.last_seen,
                    "sampled_sources": sorted(activity.sources)[:10],
                    "sampled_hosts": sorted(activity.targets)[:10],
                },
                source=single_source or "VARIOUS",
                destination=next(iter(activity.targets)) if len(activity.targets) == 1 else None,
                timestamp=activity.first_seen,
            )
        )

    logger.info("Web saldırı aracı kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
