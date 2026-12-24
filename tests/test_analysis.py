"""Analiz akışı (modules/analysis.py) testleri: komut satırından bağımsız kullanım."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest

import config
from modules import analysis, threat_detector
from modules.exporters import EXPORTERS, ExportPayload
from modules.models import RuleFailure
from modules.parser import PCAPParser
from modules.reporter import Reporter
from modules.rules import RULES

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


# --- Kural yalıtımı ---


def _break_rule(monkeypatch, name: str, error: BaseException):
    def broken(_ctx):
        raise error

    broken.__name__ = name
    monkeypatch.setattr(
        threat_detector, "RULES", tuple(broken if rule.__name__ == name else rule for rule in RULES)
    )


def test_a_crashing_rule_does_not_stop_the_others(monkeypatch):
    """Tek kuralın istisnası daha önce hiç rapor çıkmamasına yol açıyordu."""
    expected = [
        f for f in analysis.analyze(DEMO_CAPTURE, use_intel=False).findings
        if f.rule_id != "SEC-ICMP-FLOOD-001"
    ]
    _break_rule(monkeypatch, "detect_icmp_flood", KeyError("gizli-metin"))

    result = analysis.analyze(DEMO_CAPTURE, use_intel=False)

    assert result.findings == expected
    assert result.details.failed_rules == (RuleFailure("detect_icmp_flood", "KeyError"),)


def test_memory_error_is_not_treated_as_a_rule_failure(monkeypatch):
    _break_rule(monkeypatch, "detect_icmp_flood", MemoryError())

    with pytest.raises(MemoryError):
        analysis.analyze(DEMO_CAPTURE, use_intel=False)


def test_crash_while_building_intel_findings_keeps_local_findings(monkeypatch, provider):
    provider.query.return_value = None
    failing = MagicMock(side_effect=ValueError("x"), __name__="build_intel_findings")
    monkeypatch.setattr(analysis, "build_intel_findings", failing)

    result = analysis.analyze(DEMO_CAPTURE)

    assert result.findings
    assert result.details.failed_rules == (RuleFailure("build_intel_findings", "ValueError"),)


def _write_all_outputs(result, tmp_path, monkeypatch) -> dict[str, str]:
    """Sonucu dört biçimde yazar; biçim adı -> okunabilir metin."""
    from pypdf import PdfReader

    monkeypatch.setattr(config, "REPORTS_DIR", tmp_path / "reports")
    common = {
        "statistics": result.statistics, "findings": result.findings, "threat_intel": result.threat_intel,
        "source_file": DEMO_CAPTURE, "analysis_duration": 1.0, "details": result.details,
    }
    texts = {"html": Reporter().generate(**common).read_text(encoding="utf-8")}
    payload = ExportPayload.build(**common)
    for name, exporter in EXPORTERS.items():
        paths = exporter().export(payload, tmp_path / "out")
        if name == "pdf":
            texts[name] = "\n".join(page.extract_text() for page in PdfReader(paths[0]).pages)
        else:
            texts[name] = "\n".join(p.read_text(encoding="utf-8-sig") for p in paths)
    return texts


def test_failed_rule_is_visible_in_every_output(tmp_path, monkeypatch):
    _break_rule(monkeypatch, "detect_icmp_flood", KeyError("gizli-metin"))

    texts = _write_all_outputs(analysis.analyze(DEMO_CAPTURE, use_intel=False), tmp_path, monkeypatch)

    assert set(texts) == {"html", "json", "csv", "pdf"}
    for name, text in texts.items():
        assert "detect_icmp_flood" in text, name
        assert "KeyError" in text, name
        assert "gizli-metin" not in text, name
    assert "(analiz eksik)" in texts["html"]
    assert "(analiz eksik)" in texts["pdf"]


def test_complete_analysis_shows_no_failure_warning(tmp_path, monkeypatch):
    texts = _write_all_outputs(analysis.analyze(DEMO_CAPTURE, use_intel=False), tmp_path, monkeypatch)

    assert "analiz eksik" not in texts["html"] + texts["pdf"]
    assert "Çalışmayan Kural" not in texts["html"] + texts["pdf"]
