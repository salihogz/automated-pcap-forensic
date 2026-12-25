# tests/test_xss.py
"""Siteler arası betik denemesi: SEC-XSS-001."""
import pytest

import config
from modules.app_layer.http import read_http
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
ATTACKER, SERVER = "203.0.113.5", "192.168.1.80"


def _packet(payload: bytes, offset=0.0, *, src=ATTACKER, dst=SERVER, sport=40000, dport=80, **overrides) -> PacketInfo:
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src, "dst_ip": dst, "is_ipv6": ":" in src,
        "network_protocol": "IPv6" if ":" in src else "IPv4", "transport_protocol": "TCP",
        "application_protocol": "HTTP", "length": len(payload) + 54, "src_port": sport, "dst_port": dport,
        "tcp_flags": "PA", "app": read_http(payload),
    }
    return PacketInfo(**(fields | overrides))


def _get(target: str, offset=0.0, *, agent="Mozilla/5.0 (X11; Linux x86_64)", **kwargs) -> PacketInfo:
    return _packet(f"GET {target} HTTP/1.1\r\nHost: a.test\r\nUser-Agent: {agent}\r\n\r\n".encode(), offset, **kwargs)


def _post(body: str, offset=0.0, *, target="/form", **kwargs) -> PacketInfo:
    return _packet(f"POST {target} HTTP/1.1\r\nHost: a.test\r\n\r\n{body}".encode(), offset, **kwargs)


def _reply(status: int, offset: float, *, src=ATTACKER, dst=SERVER, sport=40000) -> PacketInfo:
    """`src` isteği gönderen istemcidir; yanıt ona gider."""
    return _packet(f"HTTP/1.1 {status} X\r\n\r\n".encode(), offset, src=dst, dst=src, sport=80, dport=sport)


SCRIPT = "/s?q=<script>alert(1)</script>"


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-XSS-001"]


@pytest.mark.parametrize(("value", "technique"), [
    ("<script>alert(1)</script>", "script etiketi"),
    ("%253Cscript%253Ealert(1)%253C/script%253E", "script etiketi"),
    ("\"><script+src=//x.test/a.js>", "script etiketi"),
    ("<img+src=x+onerror=alert(document.cookie)>", "Olay özniteliği"),
    ("<svg/onload=confirm`1`>", "Olay özniteliği"),
    ("javascript:alert(1)", "javascript: adresi"),
    ("<a+href='javascript:eval(name)'>", "javascript: adresi"),
    ("\"+autofocus+onfocus=alert(1)+x=\"", "Öznitelikten kaçış"),
])
def test_accepted_script_is_medium(value, technique):
    [finding] = _findings([_get(f"/s?q={value}"), _reply(200, 1)])

    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence["attack_techniques"] == [technique]


@pytest.mark.parametrize("target", [
    "/s?q=a<b", "/s?q=<b>kal%C4%B1n</b>", "/s?q=script+alert+nedir", "/s?q=\"on+sale\"",
    "/go?u=javascript:void(0)", "/go?u=javascript:;", "/s?name='x'&online=1", "/s?q=C%2B%2B+vector<int>",
])
def test_ordinary_requests_are_silent(target):
    assert _findings([_get(target), _reply(200, 1)]) == []


@pytest.mark.parametrize("body", [
    "content=<p>Merhaba</p>",
    "content=<script async src='https://maps.test/a.js'></script>",
    '{"html": "<div onclick=\\"openMenu()\\">x</div>"}',
])
def test_pasted_html_is_silent(body):
    assert _findings([_post(body), _reply(200, 1)]) == []


def test_payload_in_body_is_found():
    [finding] = _findings([_post("message=<script>alert(1)</script>"), _reply(200, 1)])

    assert finding.severity is ThreatSeverity.MEDIUM


def test_script_without_payload_in_query_is_low():
    """Reklam etiketleri adres parametresinde betik taşır."""
    [finding] = _findings([_get("/ad?tag=<script src='https://ads.test/a.js'></script>"), _reply(200, 1)])

    assert finding.severity is ThreatSeverity.LOW
    assert "meşru" in finding.description


@pytest.mark.parametrize("status", [403, 404, 302, 500, None])
def test_not_accepted_is_low(status):
    packets = [_get(SCRIPT)] + ([_reply(status, 1)] if status else [])

    assert _findings(packets)[0].severity is ThreatSeverity.LOW


def test_article_about_xss_is_low_and_does_not_hide_an_attempt():
    article = _post("text=" + "yazı " * config.WEB_PROSE_WORD_COUNT + "<script>alert(1)</script>")

    assert _findings([article, _reply(200, 1)])[0].severity is ThreatSeverity.LOW
    [finding] = _findings([article, _reply(200, 1), _get(SCRIPT, 2), _reply(200, 3)])
    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence["request_count"] == 1


def test_evidence_is_complete():
    packets = [
        _get(SCRIPT), _reply(200, 1), _get("/temiz", 2), _reply(200, 3),
        _get("/s?q=<svg/onload=alert(2)>", 4), _reply(403, 5),
    ]

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (ATTACKER, SERVER, T0)
    assert finding.evidence == {
        "request_count": 2, "success_status_count": 1, "response_statuses": ["200 (1 kez)", "403 (1 kez)"],
        "attack_techniques": ["Olay özniteliği", "script etiketi"], "web_hosts": ["a.test"],
        "sampled_requests": [
            "GET /s [sorgu] <script>alert(1)</script>", "GET /s [sorgu] <svg/onload=alert(2)>",
        ],
        "first_seen_epoch": T0, "last_seen_epoch": T0 + 4,
    }
    assert "kurban" in finding.description


def test_one_finding_per_pair():
    packets = [_get(SCRIPT, i, sport=40000 + i) for i in range(50)]
    packets.append(_get(SCRIPT, 60, src="203.0.113.6"))

    assert [f.source for f in _findings(packets)] == [ATTACKER, "203.0.113.6"]


def test_reply_and_untimed_packets_are_ignored():
    assert _findings([_reply(200, 1)]) == []
    assert _findings([_get(SCRIPT, epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings([_get(SCRIPT, src="2001:db8::5", dst="2001:db8::80")])

    assert finding.source == "2001:db8::5"


def test_script_in_the_client_name_is_not_an_attack_on_the_page():
    assert _findings([_get("/", agent="<script>alert(1)</script>")]) == []
