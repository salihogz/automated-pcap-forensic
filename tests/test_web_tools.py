# tests/test_web_tools.py
"""Web saldırı aracı kuralı: SEC-WEB-TOOL-001."""
import random

import pytest

import config
from modules.app_layer.http import HttpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.10", "93.184.216.34"
LIMIT = config.WEB_TOOL_MAX_EXTERNAL_SOURCES


def _ask(offset, agent, src=CLIENT, dst=SERVER, dport=80, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": "HTTP", "length": 300, "src_port": 40000, "dst_port": dport, "tcp_flags": "PA",
        "app": HttpMessage(False, method="GET", target="/", user_agent=agent),
    }
    return PacketInfo(**(fields | overrides))


def _outsider(i: int) -> str:
    return f"93.184.{i // 200}.{i % 200 + 1}"


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-WEB-TOOL-001"]


@pytest.mark.parametrize(("agent", "name", "severity"), [
    ("sqlmap/1.7.2#stable (https://sqlmap.org)", "sqlmap", ThreatSeverity.MEDIUM),
    ("Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:000001)", "Nikto", ThreatSeverity.MEDIUM),
    ("Mozilla/5.0 (Hydra)", "Hydra", ThreatSeverity.MEDIUM),
    ("Fuzz Faster U Fool v2.0.0", "ffuf", ThreatSeverity.MEDIUM),
    ("GOBUSTER/3.6", "gobuster", ThreatSeverity.MEDIUM),
    ("Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", "Nmap", ThreatSeverity.LOW),
    ("Mozilla/5.0 zgrab/0.x", "ZGrab", ThreatSeverity.LOW),
])
def test_tool_names(agent, name, severity):
    [finding] = _findings([_ask(0, agent)])

    assert (finding.evidence["tool_names"], finding.severity) == ([name], severity)


@pytest.mark.parametrize("agent", [
    "Technikto/2.0",  # araç adı başka bir kelimenin içinde
    None, "", "curl/8.5.0", "python-requests/2.31", "NZBHydra2", "Hydra/1.0", "mynikton/1.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
])
def test_ordinary_clients_are_silent(agent):
    assert _findings([_ask(0, agent)]) == []


def test_evidence_is_complete():
    """Aynı kaynağın iki aracı tek bulgudur; ağır olan önemi belirler."""
    packets = [_ask(0, "masscan/1.3"), _ask(5, "sqlmap/1.7", dport=8080), _ask(9, "sqlmap/1.7", dst="93.184.216.35")]
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (CLIENT, None, T0)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "tool_names": ["masscan", "sqlmap"], "request_count": 3, "distinct_source_count": 1,
        "distinct_host_count": 2, "sampled_ports": [80, 8080], "first_seen_epoch": T0, "last_seen_epoch": T0 + 9,
        "sampled_sources": [CLIENT], "sampled_hosts": [SERVER, "93.184.216.35"],
    }


def test_internet_noise_becomes_one_finding_above_the_limit():
    few = [_ask(i, "zgrab/0.x", src=_outsider(i), dst=CLIENT) for i in range(LIMIT)]
    extra = _ask(LIMIT, "zgrab/0.x", src=_outsider(LIMIT), dst=CLIENT)

    assert len(_findings(few)) == LIMIT
    [finding] = _findings([*few, extra])
    assert (finding.source, finding.destination) == ("VARIOUS", CLIENT)
    assert finding.evidence["distinct_source_count"] == LIMIT + 1
    assert len(finding.evidence["sampled_sources"]) == 10


def test_internal_source_is_not_lost_in_internet_noise():
    noise = [_ask(i, "zgrab/0.x", src=_outsider(i), dst="192.168.1.5") for i in range(LIMIT * 3)]

    assert {f.source for f in _findings([*noise, _ask(1, "sqlmap/1.7")])} == {"VARIOUS", CLIENT}


def test_answer_carrying_the_name_accuses_nobody():
    answer = HttpMessage(True, status=200, user_agent="sqlmap/1.7")

    assert _findings([_ask(0, None, src=SERVER, dst=CLIENT, app=answer)]) == []


def test_packets_without_time_are_ignored():
    assert _findings([_ask(0, "sqlmap/1.7", epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings([_ask(0, "sqlmap/1.7", src="2a00:1450:1::5", dst="2a00:1450:2::1")])

    assert (finding.source, finding.destination) == ("2a00:1450:1::5", "2a00:1450:2::1")
