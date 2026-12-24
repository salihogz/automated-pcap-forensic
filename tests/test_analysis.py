"""Analiz akışı (modules/analysis.py) testleri: komut satırından bağımsız kullanım."""

import re
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import config
from modules import analysis, threat_detector
from modules.exporters import EXPORTERS, ExportPayload
from modules.models import IntelSkipReason, PacketInfo, RuleFailure, ThreatFinding, ThreatSeverity
from modules.parser import PCAPParser
from modules.reporter import Reporter
from modules.rules import RULES
from modules.threat_intel import NormalizedIOCResult, ProviderErrorCode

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

    assert len(result.packets) == result.statistics.total_packets == 850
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
    packets = _packets(("8.8.8.8", 1))

    assert analysis.analyze_packets(packets, use_intel=False).threat_intel == {}
    provider.query.assert_not_called()

    analysis.analyze_packets(packets)  # karşıt örnek: açıkken aynı IP sorulur
    assert provider.query.call_count == 1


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
    html = Reporter().generate(**common).read_text(encoding="utf-8")
    # Gömülü grafiklerin base64 metni, aranan sayılara rastlantıyla uyabilir.
    texts = {"html": re.sub(r"data:image/[^\"']+", "", html)}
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


# --- Threat Intelligence sınırları ---


def _packets(*flows: tuple[str, int]) -> list[PacketInfo]:
    return [
        PacketInfo(i, 1.7e9 + i, ip, "10.0.0.1", False, "IPv4", "UDP", None, length, 40000, 9999, None)
        for i, (ip, length) in enumerate(flows)
    ]


def _finding(source: str, severity: ThreatSeverity) -> ThreatFinding:
    return ThreatFinding("SEC-X", "t", severity, "d", {}, source, "10.0.0.1")


def _rate_limited(ip) -> NormalizedIOCResult:
    return NormalizedIOCResult(
        "FakeProvider", str(ip), None, None, (), None, datetime.now(UTC), ProviderErrorCode.RATE_LIMITED, "429", None
    )


def test_priority_is_findings_by_severity_then_volume_then_ip():
    ip_bytes = {"8.8.8.8": 10, "9.9.9.9": 10, "1.1.1.1": 9000, "5.5.5.5": 1, "6.6.6.6": 1}
    findings = [_finding("5.5.5.5", ThreatSeverity.LOW), _finding("6.6.6.6", ThreatSeverity.HIGH)]

    assert analysis._prioritize_ips(ip_bytes, findings) == [
        "6.6.6.6", "5.5.5.5", "1.1.1.1", "8.8.8.8", "9.9.9.9",
    ]


def test_spoofed_flood_cannot_push_the_real_peer_out_of_the_limit(provider):
    spoofed = [(f"45.{i // 250}.{i % 250}.7", 60) for i in range(700)]
    packets = _packets(*spoofed, ("93.184.216.34", 90000))

    result = analysis.analyze_packets(packets, intel_limit=3)

    asked = [str(call.args[0]) for call in provider.query.call_args_list]
    assert len(asked) == 3
    assert "93.184.216.34" in asked
    assert result.details.intel.public_ip_count == 701
    assert result.details.intel.queried_ip_count == 3
    assert result.details.intel.skipped == ((IntelSkipReason.IP_LIMIT, 698),)


def test_default_limit_comes_from_config(monkeypatch, provider):
    monkeypatch.setattr(config, "THREAT_INTEL_MAX_IPS", 2)

    analysis.analyze_packets(_packets(("8.8.8.8", 1), ("9.9.9.9", 1), ("1.1.1.1", 1)))

    assert provider.query.call_count == 2


def test_no_new_query_starts_after_the_time_budget(monkeypatch, provider):
    monkeypatch.setattr(config, "THREAT_INTEL_TIME_BUDGET_SECONDS", 0)

    result = analysis.analyze_packets(_packets(("8.8.8.8", 1), ("9.9.9.9", 1)))

    provider.query.assert_not_called()
    assert result.threat_intel == {}
    assert result.details.intel.skipped == ((IntelSkipReason.TIME_BUDGET, 2),)


def test_exhausted_quota_stops_queries_and_is_not_counted_as_queried(monkeypatch, provider):
    monkeypatch.setattr(analysis, "MAX_THREAT_INTEL_WORKERS", 1)
    provider.query.side_effect = _rate_limited

    result = analysis.analyze_packets(_packets(*((f"8.8.8.{i}", 1) for i in range(1, 21))))

    assert provider.query.call_count == 1
    assert result.threat_intel == {}
    assert result.details.intel.skipped == ((IntelSkipReason.QUOTA, 20),)
    assert result.details.intel.rate_limited_providers == ("FakeProvider",)


def test_missing_api_keys_and_no_intel_are_reported_as_reasons(provider):
    packets = _packets(("8.8.8.8", 1))
    disabled = analysis.analyze_packets(packets, use_intel=False)
    provider.is_configured.return_value = False
    keyless = analysis.analyze_packets(packets)

    assert disabled.details.intel.skipped == ((IntelSkipReason.DISABLED, 1),)
    assert keyless.details.intel.skipped == ((IntelSkipReason.NO_API_KEY, 1),)
    provider.query.assert_not_called()


def test_skipped_ip_count_is_visible_in_every_output(tmp_path, monkeypatch, provider):
    packets = _packets(*((f"8.8.8.{i}", 1) for i in range(1, 100)))
    result = analysis.analyze_packets(packets, intel_limit=12)

    texts = _write_all_outputs(result, tmp_path, monkeypatch)

    assert provider.query.call_count == 12
    for name in ("html", "pdf"):
        flat = " ".join(texts[name].split())
        assert "sorgulanmayan: 87" in flat, name
        assert "IP sayısı sınırı: 87" in flat, name
    assert '"skipped_ip_count": 87' in texts["json"]
    assert "intel_coverage,skipped_ip_count,87" in texts["csv"]


# --- Kullanılan eşikler ---


def test_thresholds_used_are_written_to_every_output(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PORT_SCAN_PORT_THRESHOLD", 4321)

    result = analysis.analyze(DEMO_CAPTURE, use_intel=False, intel_limit=77)
    # Rapor, yazıldığı andaki değil ANALİZDE kullanılan değeri göstermeli.
    monkeypatch.setattr(config, "PORT_SCAN_PORT_THRESHOLD", 9999)
    texts = _write_all_outputs(result, tmp_path, monkeypatch)

    for name, text in texts.items():
        assert "4321" in text, name
        assert "9999" not in text, name
    assert '"PORT_SCAN_PORT_THRESHOLD": 4321' in texts["json"]
    assert '"THREAT_INTEL_MAX_IPS": 77' in texts["json"]
    assert "setting,PORT_SCAN_PORT_THRESHOLD,4321" in texts["csv"]
