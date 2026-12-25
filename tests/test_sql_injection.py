# tests/test_sql_injection.py
"""SQL enjeksiyonu denemesi: SEC-SQLI-001."""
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


def _findings(packets) -> list[ThreatFinding]:
    return [f for f in ThreatDetector().detect(packets) if f.rule_id == "SEC-SQLI-001"]


def _accepted(count: int) -> list[PacketInfo]:
    """Her biri 200 alan, birbirinden farklı `count` UNION denemesi."""
    packets = []
    for i in range(count):
        packets += [_get(f"/i?id={i}'+union+select+1,{i}--+-", i * 2), _reply(200, i * 2 + 1)]
    return packets


@pytest.mark.parametrize(("value", "technique"), [
    ("1'+UNION+ALL+SELECT+NULL,NULL--+-", "UNION SELECT"),
    ("-1+union+select+user,pw+from+users", "UNION SELECT"),
    ("1'/**/union/**/select/**/1,2", "UNION SELECT"),
    ("1'+/*!50000union*/+/*!50000select*/+1,2", "UNION SELECT"),
    ("1%2527%2520union%2520select%25201,2", "UNION SELECT"),
    ("1+AND+(SELECT+9+FROM+(SELECT(SLEEP(5)))x)", "Zaman gecikmesi"),
    ("1';waitfor+delay+'0:0:5'--", "Zaman gecikmesi"),
    ("1'+and+extractvalue(1,concat(0x7e,version()))", "Hata tabanlı"),
    ("'+or+1=1+limit+1", "Mantıksal koşul"),
    ("'+or+'1'='1", "Mantıksal koşul"),
    ("1)+and+5678=5678", "Mantıksal koşul"),
    ("admin'--+", "Sorguyu yorumla kesme"),
    ("1'+order+by+7", "Sütun sayma"),
    ("1;drop+table+users", "Ardışık sorgu"),
])
def test_injection_structures(value, technique):
    [finding] = _findings([_get(f"/i?id={value}")])

    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence["attack_techniques"] == [technique]


@pytest.mark.parametrize("target", [
    "/search?q=select+name+from+users",
    "/search?q=union+select+nedir",
    "/search?q=union+select+null+ne+demek",
    "/search?q=rock+and+roll+1+or+2",
    "/search?q=it's+or+isn't",
    "/pma?sql_query=SELECT+a+FROM+t+WHERE+b=1+UNION+SELECT+1,2",
    "/jql?q=project+=+'X'+and+status+=+'Open'",
    "/odata?$filter=Name+eq+'a'+and+Age+gt+5",
    "/list?sort=name&order=by&page=1",
    "/run?code=import+time;+time.sleep(5)",
    "/credit-union/select-account",
])
def test_ordinary_requests_are_silent(target):
    assert _findings([_get(target)]) == []


def test_sql_api_body_is_silent():
    assert _findings([_post('{"query": "SELECT a FROM t WHERE b = \'x\' UNION SELECT 1, 2"}')]) == []


def test_blog_post_about_sql_is_only_low():
    words = "yazı " * config.WEB_PROSE_WORD_COUNT

    [finding] = _findings([_post(f"text={words}1' union select 1,2"), _reply(200, 1)])
    [direct] = _findings([_post("text=1' union select 1,2")])

    assert finding.severity is ThreatSeverity.LOW
    assert "uzun bir metnin" in finding.description
    assert direct.severity is ThreatSeverity.MEDIUM


def test_prose_does_not_hide_a_real_attempt():
    words = "yazı " * config.WEB_PROSE_WORD_COUNT

    [finding] = _findings([_post(f"text={words}1' union select 1,2"), _get("/i?id=1'+or+1=1", 5)])

    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence["request_count"] == 1


def test_accepted_threshold_is_inclusive():
    threshold = config.SQLI_ACCEPTED_THRESHOLD

    assert _findings(_accepted(threshold - 1))[0].severity is ThreatSeverity.MEDIUM
    assert _findings(_accepted(threshold))[0].severity is ThreatSeverity.HIGH


def test_same_accepted_request_does_not_raise_severity():
    packets = []
    for i in range(config.SQLI_ACCEPTED_THRESHOLD * 2):
        packets += [_get("/i?id=1'+or+1=1", i * 2), _reply(200, i * 2 + 1)]

    assert _findings(packets)[0].severity is ThreatSeverity.MEDIUM


def test_evidence_is_complete():
    packets = [
        _get("/i?id=1'+or+1=1", 0), _reply(200, 1),
        _get("/i?id=1'+order+by+3", 2), _reply(500, 3),
        _get("/temiz", 4), _reply(200, 5),
        _post("user=a&password=x'--", 6),
    ]

    [finding] = _findings(packets)

    assert (finding.source, finding.destination, finding.timestamp) == (ATTACKER, SERVER, T0)
    assert finding.evidence == {
        # Parola alanındaki deneme de sayılır ama değeri yazılmaz (ikinci denetim H17).
        "request_count": 3, "success_status_count": 1, "response_statuses": ["200 (1 kez)", "500 (1 kez)"],
        "attack_techniques": ["Mantıksal koşul", "Parola alanında (değer gizlendi)", "Sütun sayma"],
        "web_hosts": ["a.test"],
        "sampled_requests": [
            "GET /i [sorgu] 1' or 1=1", "GET /i [sorgu] 1' order by 3", "POST /form [gizlenen alan] ***",
        ],
        "first_seen_epoch": T0, "last_seen_epoch": T0 + 6, "masked_suspicious_count": 1,
    }
    assert "kanıtlamaz" in finding.description


def test_strong_password_alone_is_silent():
    assert _findings([_post("user=a&password=x'--%3B$", i) for i in range(20)]) == []


def test_tool_signature():
    [finding] = _findings([_get("/i?id=1", agent="sqlmap/1.8#stable (https://sqlmap.org)")])

    assert finding.evidence["attack_techniques"] == ["sqlmap aracı"]


def test_one_finding_per_pair():
    packets = [_get("/i?id=1'+or+1=1", i, sport=40000 + i) for i in range(50)]
    packets.append(_get("/i?id=1'+or+1=1", 60, dst="192.168.1.81"))

    assert [(f.source, f.destination) for f in _findings(packets)] == [
        (ATTACKER, SERVER), (ATTACKER, "192.168.1.81"),
    ]


def test_answering_server_is_not_the_attacker():
    assert _findings([_reply(200, 1)]) == []
    assert _findings([_get("/i?id=1'+or+1=1"), _reply(200, 1)])[0].source == ATTACKER


def test_packets_without_time_are_ignored():
    assert _findings([_get("/i?id=1'+or+1=1", epoch_time=0.0)]) == []


def test_ipv6():
    [finding] = _findings([_get("/i?id=1'+or+1=1", src="2001:db8::5", dst="2001:db8::80")])

    assert (finding.source, finding.destination) == ("2001:db8::5", "2001:db8::80")
