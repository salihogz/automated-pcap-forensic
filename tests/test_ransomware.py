# tests/test_ransomware.py
"""Dosya paylaşımında fidye yazılımı kuralı: SEC-RANSOMWARE-SMB-001."""
import random

import pytest

import config
from modules.app_layer.smb import SmbCommand, SmbMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.10", "192.168.1.5"
WINDOW = config.RANSOMWARE_TIME_WINDOW_SECONDS
RENAMES, WRITES = config.RANSOMWARE_RENAME_THRESHOLD, config.RANSOMWARE_OVERWRITE_THRESHOLD


def _packet(command, offset=0.0, client=CLIENT, server=SERVER, **overrides) -> PacketInfo:
    ends = (server, client, 445, 50000) if command.is_response else (client, server, 50000, 445)
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": ends[0], "dst_ip": ends[1], "is_ipv6": ":" in client,
        "network_protocol": "IPv6" if ":" in client else "IPv4", "transport_protocol": "TCP",
        "application_protocol": None, "length": 200, "src_port": ends[2], "dst_port": ends[3], "tcp_flags": "PA",
        "app": SmbMessage((command,)),
    }
    return PacketInfo(**(fields | overrides))


def _renames(count=RENAMES, *, start=0.0, step=0.125, name="d{}/rapor{}.docx.kilit", first_id=0, **fields):
    return [
        _packet(SmbCommand(2, "RENAME", False, 0, False, first_id + i, 5, path=name.format(i % 7, i)),
                start + i * step, **fields)
        for i in range(count)
    ]


def _creates(count, disposition=1, *, step=0.125, name="d{}/rapor{}.docx", writes=True, start=0.0, **fields):
    return [
        _packet(SmbCommand(2, "CREATE", False, 0, False, 10_000 + i, 5, path=name.format(i % 7, i), writes=writes,
                           disposition=disposition), start + i * step, **fields)
        for i in range(count)
    ]


def _refusals(packets):
    """Her isteğe 'erişim engellendi' yanıtı."""
    return [
        _packet(SmbCommand(2, p.app.commands[0].name, True, 0xC0000022, True, p.app.commands[0].message_id, 5),
                p.epoch_time - T0 + 0.01)
        for p in packets
    ]


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-RANSOMWARE-SMB-001"]


def test_rename_threshold_is_inclusive():
    assert _findings(_renames(RENAMES - 1)) == []
    assert len(_findings(_renames(RENAMES))) == 1


def test_window_end_is_exclusive():
    packets = _renames(RENAMES - 1)
    late = _renames(1, name="z{}/son{}.pdf.kilit", first_id=900, start=WINDOW)
    early = _renames(1, name="z{}/son{}.pdf.kilit", first_id=900, start=WINDOW - 0.5)

    assert _findings([*packets, *late]) == []
    assert len(_findings([*packets, *early])) == 1


def test_evidence_is_complete():
    packets = _renames()
    packets += _creates(7, 2, name="d{}/KURTARMA.txt")
    random.Random(1).shuffle(packets)

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (CLIENT, SERVER, T0)
    assert finding.severity is ThreatSeverity.HIGH
    assert finding.evidence == {
        "affected_file_count": RENAMES, "added_extensions": ["kilit"], "ransom_note_names": ["KURTARMA.txt"],
        "sampled_files": sorted(f"d{i % 7}/rapor{i}.docx.kilit" for i in range(RENAMES))[:10],
        "sampled_hosts": [SERVER], "time_window_seconds": WINDOW,
        "first_seen_epoch": T0, "last_seen_epoch": T0 + (RENAMES - 1) * 0.125,
    }


def test_new_encrypted_copies_count_like_renames():
    """Bazı aileler şifreli kopyayı yeni dosya olarak yazıp eskisini siler."""
    assert len(_findings(_creates(RENAMES, 2, name="d{}/rapor{}.docx.kilit"))) == 1


def test_extension_with_contact_address():
    assert _findings(_renames(name="d{}/r{}.xlsx.id-1A2B.[a@b.com].kilit"))[0].evidence["added_extensions"] == ["kilit"]


@pytest.mark.parametrize("name", [
    "d{}/rapor{}.docx",            # eşitleme: geçici ad gerçek ada çevrildi
    "d{}/foto{}.cr3",              # belge uzantısı yok
    "d{}/rapor{}.docx.bak", "d{}/yedek{}.sql.gz", "d{}/film{}.mp4.part",
    "d{}/.rapor.docx.x{}",         # rsync: her dosyada başka son ek
])
def test_ordinary_bulk_renames_are_silent(name: str):
    assert _findings(_renames(RENAMES * 5, name=name)) == []


def test_overwrite_threshold_and_severity():
    assert _findings(_creates(WRITES - 1)) == []
    [finding] = _findings(_creates(WRITES))

    assert finding.severity is ThreatSeverity.MEDIUM
    assert (finding.evidence["affected_file_count"], finding.evidence["added_extensions"]) == (WRITES, [])


@pytest.mark.parametrize("fields", [
    {"disposition": 2}, {"disposition": 5},      # yedekleme ve kopyalama yeni dosya yazar
    {"writes": False},                           # indeksleme ve virüs taraması yalnız okur
    {"name": "d/ayni.docx"},                     # tek dosyayı yüzlerce kez açan uygulama
])
def test_backup_reading_and_single_file_are_silent(fields):
    assert _findings(_creates(WRITES * 2, **fields)) == []


def test_refused_operations_are_silent():
    packets = _renames(RENAMES * 2)

    assert _findings([*packets, *_refusals(packets)]) == []


def test_many_clients_sharing_the_work_are_not_one_attacker():
    packets = [p for i in range(20) for p in _renames(RENAMES // 2, client=f"192.168.1.{50 + i}")]

    assert _findings(packets) == []


def test_long_attack_is_one_finding():
    [finding] = _findings(_renames(RENAMES * 40, step=1.0))

    assert finding.evidence["last_seen_epoch"] - finding.evidence["first_seen_epoch"] > WINDOW * 3


def test_reversed_direction_and_missing_time_are_ignored():
    assert _findings(_renames(RENAMES * 2, src_port=445, dst_port=50000)) == []
    assert _findings(_renames(RENAMES * 2, epoch_time=0.0)) == []


def test_ipv6():
    [finding] = _findings(_renames(client="fd00::10", server="fd00::5"))

    assert (finding.source, finding.destination) == ("fd00::10", "fd00::5")
