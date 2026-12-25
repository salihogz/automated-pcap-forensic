# modules/rules/__init__.py
"""
Tespit kuralları.

Yeni kural eklemek için: eşik ve pencereyi `config/` altında ilgili dosyaya yaz, ilgili dosyaya
`detect_x(ctx) -> list[ThreatFinding]` fonksiyonunu ekle ve aşağıdaki listeye
koy. Birden çok kuralın ihtiyaç duyduğu bir harita gerekiyorsa kuralda değil
`DetectionContext`'te hesaplanmalıdır.
"""
from collections.abc import Callable
from typing import Final

from modules.models import ThreatFinding
from modules.rules.amplification import detect_amplification
from modules.rules.arp_spoofing import detect_arp_spoofing
from modules.rules.bad_certificate import detect_bad_certificate
from modules.rules.beaconing import detect_beaconing
from modules.rules.cleartext_credentials import detect_cleartext_credentials
from modules.rules.command_injection import detect_command_injection
from modules.rules.context import DetectionContext
from modules.rules.cryptomining import detect_cryptomining
from modules.rules.dhcp_starvation import detect_dhcp_starvation
from modules.rules.dns import detect_dga_domains, detect_dns_tunneling, detect_long_domains
from modules.rules.dns_rebinding import detect_dns_rebinding
from modules.rules.dns_spoofing import detect_dns_spoofing
from modules.rules.executable_download import detect_executable_download
from modules.rules.exfiltration import detect_exfiltration
from modules.rules.exposed_services import detect_exposed_database, detect_exposed_remote_access
from modules.rules.failed_connections import detect_failed_tcp_connections, detect_host_sweep
from modules.rules.file_mismatch import detect_file_mismatch
from modules.rules.floods import detect_icmp_flood, detect_syn_flood, detect_udp_flood
from modules.rules.icmp_tunnel import detect_icmp_tunnel
from modules.rules.kerberoast import detect_kerberoasting
from modules.rules.kerberos_logins import detect_kerberos_bruteforce
from modules.rules.lateral import detect_lateral_movement
from modules.rules.log4shell import detect_log4shell
from modules.rules.logins import detect_distributed_logins, detect_login_bursts
from modules.rules.name_poisoning import detect_name_poisoning
from modules.rules.nxdomain import detect_nxdomain_burst
from modules.rules.odd_ports import detect_odd_port
from modules.rules.old_tls import detect_old_tls
from modules.rules.path_traversal import detect_path_traversal
from modules.rules.peer_to_peer import detect_peer_to_peer
from modules.rules.port_scans import detect_port_scan, detect_syn_scan
from modules.rules.ransomware import detect_smb_ransomware
from modules.rules.recon import detect_ping_sweep, detect_stealth_scan
from modules.rules.remote_execution import detect_remote_execution
from modules.rules.remote_tools import detect_remote_tool
from modules.rules.rogue_dhcp import detect_rogue_dhcp
from modules.rules.rogue_router import detect_rogue_router
from modules.rules.slow_exfiltration import detect_slow_exfiltration
from modules.rules.smb_legacy import detect_smb1
from modules.rules.snmp import detect_default_snmp
from modules.rules.spam import detect_spam_sender
from modules.rules.sql_injection import detect_sql_injection
from modules.rules.tcp_dos import detect_slowloris, detect_tcp_flood
from modules.rules.tor import detect_tor
from modules.rules.web_logins import detect_web_logins
from modules.rules.web_scan import detect_web_scan
from modules.rules.web_tools import detect_web_tools
from modules.rules.webshell import detect_webshell
from modules.rules.xss import detect_xss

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
    detect_nxdomain_burst,
    detect_dns_rebinding,
    detect_dns_spoofing,
    detect_name_poisoning,
    detect_arp_spoofing,
    detect_rogue_router,
    detect_rogue_dhcp,
    detect_dhcp_starvation,
    detect_old_tls,
    detect_bad_certificate,
    detect_cryptomining,
    detect_odd_port,
    detect_tor,
    detect_remote_tool,
    detect_web_tools,
    detect_cleartext_credentials,
    detect_web_scan,
    detect_web_logins,
    detect_executable_download,
    detect_file_mismatch,
    detect_sql_injection,
    detect_xss,
    detect_command_injection,
    detect_path_traversal,
    detect_log4shell,
    detect_webshell,
    detect_default_snmp,
    detect_kerberos_bruteforce,
    detect_kerberoasting,
    detect_smb1,
    detect_remote_execution,
    detect_smb_ransomware,
)
