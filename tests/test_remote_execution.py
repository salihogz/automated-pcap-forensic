# tests/test_remote_execution.py
"""SMB üzerinden uzaktan komut çalıştırma kuralı: SEC-REMOTE-EXEC-001."""
import random
from itertools import count

import pytest

import config
from modules.app_layer.smb import SmbCommand, SmbMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
ADMIN, TARGET = "192.168.1.10", "192.168.1.20"
WINDOW = config.REMOTE_EXEC_TIME_WINDOW_SECONDS
_ids = count(1)


def _packet(command, offset, client, server, **overrides) -> PacketInfo:
    ends = (server, client, 445, 50000) if command.is_response else (client, server, 50000, 445)
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": ends[0], "dst_ip": ends[1], "is_ipv6": ":" in client,
        "network_protocol": "IPv6" if ":" in client else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 200, "src_port": ends[2], "dst_port": ends[3], "tcp_flags": "PA",
        "app": SmbMessage((command,)),
    }
    return PacketInfo(**(fields | overrides))


def _exchange(name, path, offset, tree, *, status=0, client=ADMIN, server=TARGET, writes=False, **overrides):
    """İstek ve çeyrek saniye sonraki yanıtı (kesri tam gösterilebilen süre; pencere sınırı şaşmasın)."""
    number = next(_ids)
    failed = status >= 0xC0000000
    return [
        _packet(SmbCommand(2, name, False, 0, False, number, tree, path=path, writes=writes),
                offset, client, server, **overrides),
        _packet(SmbCommand(2, name, True, status, failed, number, tree), offset + 0.25, client, server, **overrides),
    ]


def _share(name, tree, offset=0.0, **fields):
    return _exchange("TREE_CONNECT", f"//SRV/{name}", offset, tree, **fields)


def _open(path, tree, offset, **fields):
    return _exchange("CREATE", path, offset, tree, **fields)


def _attack(payload="KZQWRTYU.exe", pipe="svcctl", gap=1.0, share="ADMIN$", writes=True, **fields):
    return [
        *_share(share, 1, **fields), *_share("IPC$", 2, 0.1, **fields),
        *_open(payload, 1, 1.0, writes=writes, **fields), *_open(pipe, 2, 1.0 + gap, **fields),
    ]


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-REMOTE-EXEC-001"]


def test_evidence_is_complete():
    packets = _attack()
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (ADMIN, TARGET, T0 + 1.25)
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence == {
        "distinct_host_count": 1, "remote_control_pipes": ["svcctl"], "remote_exec_files": ["KZQWRTYU.exe"],
        "time_window_seconds": WINDOW, "first_seen_epoch": T0 + 1.25, "last_seen_epoch": T0 + 2.25,
        "sampled_hosts": [TARGET],
    }


@pytest.mark.parametrize("fields", [
    {"payload": "__output", "share": "C$", "writes": False},
    {"payload": "Temp/aBcDeFgH.tmp", "pipe": "atsvc", "writes": False},
    {"payload": "Windows/x.bat", "share": "C$"},
])
def test_other_tools(fields):
    assert len(_findings(_attack(**fields))) == 1


def test_window_end_is_exclusive():
    assert _findings(_attack(gap=WINDOW)) == []
    assert len(_findings(_attack(gap=WINDOW - 1))) == 1


def test_control_pipe_may_come_first():
    packets = [*_share("IPC$", 2), *_share("ADMIN$", 1), *_open("svcctl", 2, 1), *_open("a.exe", 1, 2, writes=True)]

    assert len(_findings(packets)) == 1


def test_known_tool_name_is_enough():
    assert len(_findings(_open("PSEXESVC-PC1-1234-stdin", 9, 1))) == 1


def test_each_step_alone_is_ordinary_administration():
    share, pipes = _share("ADMIN$", 1), _share("IPC$", 2)

    assert _findings([*pipes, *_open("svcctl", 2, 1)]) == []
    assert _findings([*share, *_open("setup.exe", 1, 1, writes=True)]) == []
    assert _findings(_attack(writes=False)) == []            # yönetici paylaşımından program okumak
    assert _findings(_attack(share="Ortak")) == []           # sıradan paylaşıma program kopyalamak
    assert _findings(_attack(payload="rapor.docx")) == []


def test_denied_and_unanswered_requests_are_silent():
    denied = 0xC0000022

    assert _findings(_attack(status=denied)) == []
    assert _findings([p for p in _attack() if p.dst_port == 445]) == []


def test_pending_answer_is_not_the_final_one():
    packets = _attack()
    request = packets[-2].app.commands[0]
    waiting = SmbCommand(2, "CREATE", True, 0x103, False, request.message_id, 2)
    packets.append(_packet(waiting, 2.125, ADMIN, TARGET))

    assert len(_findings(packets)) == 1


def test_deployment_to_many_hosts_is_one_finding():
    packets = [p for i in range(30) for p in _attack(server=f"192.168.1.{100 + i}")]

    [finding] = _findings(packets)

    assert (finding.source, finding.destination) == (ADMIN, None)
    assert finding.evidence["distinct_host_count"] == 30
    assert len(finding.evidence["sampled_hosts"]) == 10


def test_steps_on_different_hosts_do_not_combine():
    first = [*_share("ADMIN$", 1), *_open("a.exe", 1, 1, writes=True)]
    second = [*_share("IPC$", 2, server="192.168.1.21"), *_open("svcctl", 2, 2, server="192.168.1.21")]

    assert _findings([*first, *second]) == []


def test_packets_without_time_are_ignored():
    assert _findings(_attack(epoch_time=0.0)) == []


def test_ipv6():
    [finding] = _findings(_attack(client="fd00::10", server="fd00::20"))

    assert (finding.source, finding.destination) == ("fd00::10", "fd00::20")
