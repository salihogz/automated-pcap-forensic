"""Analiz akışı (modules/analysis.py) testleri: komut satırından bağımsız kullanım."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest

import config
from modules import analysis
from modules.parser import PCAPParser

DEMO_CAPTURE = Path(__file__).resolve().parent.parent / "samples" / "malicious" / "demo_capture.pcapng"


@pytest.fixture
def provider(monkeypatch):
    """Ağa çıkmayan, yapılandırılmış tek sağlayıcı."""
    fake = MagicMock()
    fake.name = "FakeProvider"
    fake.is_configured.return_value = True
    fake.query.return_value = None
    monkeypatch.setattr(analysis, "build_default_providers", lambda _session: [fake])
    return fake


def test_analyze_returns_everything_without_printing_or_writing(tmp_path, monkeypatch, capsys, provider):
    monkeypatch.setattr(config, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(config, "LOGS_DIR", tmp_path / "logs")
    monkeypatch.chdir(tmp_path)

    result = analysis.analyze(DEMO_CAPTURE)

    assert len(result.packets) == result.statistics.total_packets == 400
    assert {"SEC-PORT-SCAN-001", "SEC-DNS-TUNNEL-001"} <= {f.rule_id for f in result.findings}
    assert set(result.threat_intel) == {str(call.args[0]) for call in provider.query.call_args_list}
    assert result.duration_seconds > 0
    assert capsys.readouterr().out == ""
    assert list(tmp_path.iterdir()) == []


def test_analyze_packets_gives_the_same_findings_as_analyze():
    """Canlı analiz dosya olmadan, yalnız paketlerle aynı sonucu almalı."""
    packets = PCAPParser(DEMO_CAPTURE).parse()

    from_packets = analysis.analyze_packets(packets, capture_notes=["not"], use_intel=False)

    assert from_packets.findings == analysis.analyze(DEMO_CAPTURE, use_intel=False).findings
    assert from_packets.statistics.capture_notes == ["not"]


def test_use_intel_false_queries_nothing(provider):
    result = analysis.analyze(DEMO_CAPTURE, use_intel=False)

    assert result.threat_intel == {}
    provider.query.assert_not_called()


def test_analyze_raises_instead_of_swallowing_errors(tmp_path):
    with pytest.raises(FileNotFoundError):
        analysis.analyze(tmp_path / "yok.pcap")
