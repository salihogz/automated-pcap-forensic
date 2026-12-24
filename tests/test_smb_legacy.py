# tests/test_smb_legacy.py
"""Eski SMB sürümü kuralı: SEC-SMBV1-001."""
import pytest

from modules.app_layer.smb import SmbCommand, SmbMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.10", "192.168.1.5"
OLD, BOTH = ("NT LM 0.12",), ("NT LM 0.12", "SMB 2.002")


def _command(name="NEGOTIATE", version=1, is_response=False, failed=False, **fields) -> SmbCommand:
    return SmbCommand(version, name, is_response, 0xC0000022 if failed else 0, failed, 7, 5, **fields)


def _packet(command, offset=0.0, client=CLIENT, server=SERVER, port=445, **overrides) -> PacketInfo:
    ends = (server, client, port, 50000) if command.is_response else (client, server, 50000, port)
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": ends[0], "dst_ip": ends[1], "is_ipv6": ":" in client,
        "network_protocol": "IPv6" if ":" in client else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 200, "src_port": ends[2], "dst_port": ends[3], "tcp_flags": "PA",
        "app": SmbMessage((command,)),
    }
    return PacketInfo(**(fields | overrides))


def _offer(dialects=OLD, offset=0.0, **fields) -> PacketInfo:
    return _packet(_command(dialects=dialects), offset, **fields)


def _choice(dialect="SMB1", offset=1.0, version=1, **fields) -> PacketInfo:
    return _packet(_command(version=version, is_response=True, dialect=dialect), offset, **fields)


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-SMBV1-001"]


def test_server_choosing_smb1_evidence():
    [finding] = _findings([_offer(BOTH), _choice(), _choice(client="192.168.1.11", offset=9)])

    assert (finding.source, finding.destination, finding.timestamp) == (SERVER, None, T0 + 1)
    assert finding.severity is ThreatSeverity.LOW
    assert finding.evidence == {
        "smb1_client_count": 2, "sampled_hosts": [CLIENT, "192.168.1.11"],
        "first_seen_epoch": T0 + 1, "last_seen_epoch": T0 + 9,
    }


@pytest.mark.parametrize(("dialects", "severity", "only"), [
    (BOTH, ThreatSeverity.INFO, 0), (OLD, ThreatSeverity.LOW, 1),
])
def test_offer_without_acceptance_is_weaker(dialects, severity, only):
    [finding] = _findings([_offer(dialects), _choice("0x0311", version=2)])

    assert (finding.severity, finding.source) == (severity, CLIENT)
    assert finding.evidence["smb1_only_client_count"] == only


def test_many_offering_clients_are_one_finding():
    [finding] = _findings([_offer(client=f"192.168.1.{i}", offset=i) for i in range(20, 60)])

    assert finding.source == "VARIOUS"
    assert finding.evidence["distinct_source_count"] == 40
    assert len(finding.evidence["sampled_sources"]) == 10


def test_refused_negotiation_is_not_usage():
    [finding] = _findings([_offer(), _choice("")])

    assert finding.title == "SMBv1 Teklif Eden İstemciler"


def test_capture_starting_mid_connection():
    assert len(_findings([_packet(_command("SESSION_SETUP", is_response=True))])) == 1
    assert _findings([_packet(_command("SESSION_SETUP", is_response=True, failed=True))]) == []
    assert _findings([_packet(_command("SESSION_SETUP"))]) == []


def test_smb2_is_silent():
    assert _findings([_packet(_command(version=2, dialects=("0x0202",))), _choice("0x0302", version=2)]) == []
    assert _findings([_offer(("SMB 2.002", "SMB 2.???"))]) == []


def test_reversed_direction_is_ignored():
    """445'ten çıkan istek ya da başka porttan gelen yanıt kimseyi sunucu yapmaz."""
    assert _findings([_offer(src_port=445, dst_port=50000)]) == []
    assert _findings([_choice(src_port=50000, dst_port=445)]) == []


def test_packets_without_time_are_ignored():
    assert _findings([_offer(epoch_time=0.0), _choice(epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings([_choice(client="fd00::10", server="fd00::5", port=139)])

    assert finding.source == "fd00::5"
