# modules/rules/__init__.py
"""
Tespit kuralları.

Yeni kural eklemek için: eşik ve pencereyi `config.py`'ye yaz, ilgili dosyaya
`detect_x(ctx) -> list[ThreatFinding]` fonksiyonunu ekle ve aşağıdaki listeye
koy. Birden çok kuralın ihtiyaç duyduğu bir harita gerekiyorsa kuralda değil
`DetectionContext`'te hesaplanmalıdır.
"""
from collections.abc import Callable
from typing import Final

from modules.models import ThreatFinding
from modules.rules.amplification import detect_amplification
from modules.rules.beaconing import detect_beaconing
from modules.rules.context import DetectionContext
from modules.rules.dns import detect_dga_domains, detect_dns_tunneling, detect_long_domains
from modules.rules.exfiltration import detect_exfiltration
from modules.rules.exposed_services import detect_exposed_database, detect_exposed_remote_access
from modules.rules.failed_connections import detect_failed_tcp_connections, detect_host_sweep
from modules.rules.floods import detect_icmp_flood, detect_syn_flood, detect_udp_flood
from modules.rules.icmp_tunnel import detect_icmp_tunnel
from modules.rules.lateral import detect_lateral_movement
from modules.rules.logins import detect_distributed_logins, detect_login_bursts
from modules.rules.peer_to_peer import detect_peer_to_peer
from modules.rules.port_scans import detect_port_scan, detect_syn_scan
from modules.rules.recon import detect_ping_sweep, detect_stealth_scan
from modules.rules.slow_exfiltration import detect_slow_exfiltration
from modules.rules.spam import detect_spam_sender
from modules.rules.tcp_dos import detect_slowloris, detect_tcp_flood

type Rule = Callable[[DetectionContext], list[ThreatFinding]]

#: Çalışma sırası bulguların rapordaki sırasını da belirler (aynı önemdeki
#: bulgular bu sırayla listelenir); yeni kural sona eklenir.
RULES: Final[tuple[Rule, ...]] = (
    detect_port_scan,
    detect_syn_scan,
    detect_syn_flood,
    detect_icmp_flood,
    detect_failed_tcp_connections,
    detect_host_sweep,
    detect_dns_tunneling,
    detect_long_domains,
    detect_dga_domains,
    detect_exfiltration,
    detect_udp_flood,
    detect_login_bursts,
    detect_beaconing,
    detect_spam_sender,
    detect_stealth_scan,
    detect_ping_sweep,
    detect_peer_to_peer,
    detect_icmp_tunnel,
    detect_exposed_database,
    detect_exposed_remote_access,
    detect_lateral_movement,
    detect_distributed_logins,
    detect_slow_exfiltration,
    detect_amplification,
    detect_tcp_flood,
    detect_slowloris,
)
