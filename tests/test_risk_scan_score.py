# tests/test_risk_scan_score.py
"""Tek taramanın üç ayrı kuraldan puan toplamaması (2. denetim T1)."""
from dataclasses import replace

import pytest

from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.risk import compute_risk_summary
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
SCAN = ThreatFinding("SEC-PORT-SCAN-001", "t", ThreatSeverity.HIGH, "d", {}, "10.0.0.1", "10.0.0.2")
HALF_OPEN = replace(SCAN, rule_id="SEC-SYN-SCAN-001")
FAILED = replace(SCAN, rule_id="SEC-FAILED-TCP-001", severity=ThreatSeverity.MEDIUM)


def _syn_scan(src="10.0.0.1", dst="10.0.0.2") -> list[PacketInfo]:
    return [
        PacketInfo(i, T0 + i * 0.01, src, dst, False, "IPv4", "TCP", None, 60, 50000, i + 1, "S") for i in range(100)
    ]


def test_syn_scan_is_scored_once_but_every_finding_stays():
    findings = ThreatDetector().detect(_syn_scan())

    assert {f.rule_id for f in findings} >= {SCAN.rule_id, HALF_OPEN.rule_id, FAILED.rule_id}
    summary = compute_risk_summary(findings)
    assert (summary.risk_score, summary.risk_level) == (15, "YÜKSEK")
    assert summary.total_findings == len(findings) == sum(summary.severity_counts.values())


@pytest.mark.parametrize("findings", [[SCAN, HALF_OPEN, FAILED], [FAILED, HALF_OPEN, SCAN]])
def test_heaviest_scan_finding_decides_in_any_order(findings):
    assert compute_risk_summary(findings).risk_score == 15


def test_failed_connections_alone_keep_their_own_weight():
    assert compute_risk_summary([FAILED]).risk_score == 5


@pytest.mark.parametrize("other", [
    replace(SCAN, source="10.0.0.9"), replace(HALF_OPEN, destination="10.0.0.9"),
    # Aynı çiftteki başka saldırı taramanın gölgesinde kalmaz.
    replace(SCAN, rule_id="SEC-LOGIN-BURST-001"), replace(SCAN, rule_id="SEC-HOST-SWEEP-001"),
])
def test_separate_events_are_still_added(other):
    assert compute_risk_summary([SCAN, HALF_OPEN, FAILED, other]).risk_score == 30
