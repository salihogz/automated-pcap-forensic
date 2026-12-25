# tests/test_audit5_mutations.py
"""Beşinci denetimde testlerin yakalamadığı altı kod değişikliği; her biri artık bir testi düşürür."""
from unittest.mock import MagicMock

import pytest

from modules.intel_findings import build_intel_findings
from modules.rules.connections import collect_failed_syns
from modules.rules.flows import Flow
from tests.test_audit2_rules import _kept
from tests.test_audit3_rules import CLIENT, OUTSIDE, SERVER, T0, _packet
from tests.test_audit5_missed import _answer, _ask, _repeated
from tests.test_http_common import _pairs


def test_six_copies_are_a_flood_even_in_both_directions(tmp_path):
    """Hiçbir yakalama düzeni paketi altı kez yazmaz; kopya sayılsa sel yarıya inerdi."""
    packets, times = _repeated(6, both_ways=True)
    assert _kept(tmp_path, packets, times) == len(packets)


def test_retransmitted_request_leaves_the_connection_unpaired():
    """Yineleme gerçek bir ikinci istek mi bilinmez: kaç yanıt bekleneceği belirsizdir, yanlış kod yazılmaz."""
    packets = [
        _ask(0, "/a"), _ask(0.1, "/a"), _ask(0.2, "/b"), _answer(0.3, 404), _answer(0.4, 200),
        _ask(0.5, "/c"), _answer(0.6, 403),
    ]
    assert _pairs(packets) == [("/a", None), ("/b", None), (None, 404), (None, 200), ("/c", None), (None, 403)]


@pytest.mark.parametrize("status", [200, 204, 299])
def test_only_interim_answers_are_skipped(status):
    assert _pairs([_ask(0, "/a"), _answer(1, 199), _answer(2, status)]) == [("/a", status)]


@pytest.mark.parametrize(("sent", "received", "served"), [(2, 2, False), (3, 1, False), (3, 2, True)])
def test_connection_is_served_only_after_both_sides_spoke(sent, received, served):
    flow = Flow(
        CLIENT, 50000, SERVER, 80, "TCP", T0, T0, established=True, sent_packets=sent, received_packets=received,
    )
    assert flow.served is served


def test_failed_connection_is_represented_by_its_earliest_syn():
    late, early = (_packet(at, CLIENT, 50000, SERVER, 80, flags="S") for at in (3, 1))
    assert collect_failed_syns([late, early]) == [early]
    assert collect_failed_syns([early, late]) == [early]


def test_packet_without_time_does_not_date_the_intel_finding():
    result = MagicMock(source="X", ip=OUTSIDE, is_malicious=True, raw_score=9, provider_error_code=None)
    packets = [_packet(-T0, CLIENT, 1, OUTSIDE, 80), _packet(5, CLIENT, 1, OUTSIDE, 80)]
    [finding] = build_intel_findings({OUTSIDE: [result]}, packets)
    assert finding.timestamp == T0 + 5
