# tests/test_web_requests.py
"""Web kurallarının ortak yardımcısı: istek/yanıt eşleme ve değer çözme."""
import pytest

import config
from modules.app_layer.http import read_http
from modules.models import PacketInfo
from modules.rules.context import DetectionContext
from modules.rules.web_requests import (
    BODY,
    PATH,
    QUERY,
    USER_AGENT,
    decode_url,
    group_hits,
    hit_evidence,
    is_prose,
    make_hit,
)

T0 = 1_700_000_000.0
CLIENT, SERVER = "203.0.113.5", "192.168.1.80"


def _packet(payload: bytes, offset=0.0, *, reply=False, sport=40000, **overrides) -> PacketInfo:
    client, server = (CLIENT, sport), (SERVER, 80)
    source, target = (server, client) if reply else (client, server)
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": source[0], "dst_ip": target[0], "is_ipv6": False,
        "network_protocol": "IPv4", "transport_protocol": "TCP", "application_protocol": "HTTP",
        "length": len(payload) + 54, "src_port": source[1], "dst_port": target[1], "tcp_flags": "PA",
        "app": read_http(payload),
    }
    return PacketInfo(**(fields | overrides))


def _get(target: str, offset=0.0, **kwargs) -> PacketInfo:
    return _packet(f"GET {target} HTTP/1.1\r\nHost: a.test\r\n\r\n".encode(), offset, **kwargs)


def _post(body: str, offset=0.0) -> PacketInfo:
    return _packet(f"POST /p HTTP/1.1\r\nHost: a.test\r\n\r\n{body}".encode(), offset)


def _reply(status: int, offset: float, **kwargs) -> PacketInfo:
    return _packet(f"HTTP/1.1 {status} X\r\n\r\n".encode(), offset, reply=True, **kwargs)


def _texts(packet: PacketInfo, location: str) -> list[tuple[str, str]]:
    [request] = DetectionContext([packet]).web_requests
    return [(value.name, value.text) for value in request.values if value.location == location]


def _statuses(*packets: PacketInfo) -> list[int | None]:
    return [request.status for request in DetectionContext(list(packets)).web_requests]


def test_status_is_matched_per_request():
    assert _statuses(_get("/a"), _reply(200, 1), _get("/b", 2), _reply(404, 3)) == [200, 404]


def test_interim_reply_is_not_the_answer():
    assert _statuses(_get("/a"), _reply(100, 1), _reply(500, 2)) == [500]


def test_overlapping_requests_get_no_status():
    """Yanlış kod vermek yerine kodsuz bırakılır; bütün yanıtlar gelince belirsizlik kalmaz."""
    packets = [_get("/a"), _get("/b", 1), _reply(200, 2), _reply(404, 3), _get("/c", 4), _reply(302, 5)]

    assert _statuses(*packets) == [200, 404, 302]
    assert _statuses(*packets[:3], *packets[4:]) == [None, None, None]


def test_other_connection_does_not_answer():
    assert _statuses(_get("/a"), _reply(200, 1, sport=40001)) == [None]


def test_identical_answers_all_count():
    assert _statuses(_get("/a"), _reply(200, 1), _get("/b", 2), _reply(200, 3)) == [200, 200]


def test_retransmission_is_one_request():
    assert _statuses(_get("/a"), _get("/a", 0.2), _reply(200, 1)) == [200]


def test_packets_are_read_in_time_order():
    assert _statuses(_reply(200, 1), _get("/a")) == [200]


def test_packets_without_time_or_address_are_ignored():
    assert DetectionContext([_get("/a", epoch_time=0.0), _get("/a", src_ip=None)]).web_requests == []


def test_query_fields_are_split_before_decoding():
    packet = _get("/s?q=a%26b%3Dc+d&empty=&flag")

    assert _texts(packet, QUERY) == [("q", "a&b=c d"), ("empty", ""), ("", "flag")]


def test_path_and_user_agent():
    packet = _packet(b"GET /a%20b+c HTTP/1.1\r\nUser-Agent: curl/8\r\n\r\n")

    assert _texts(packet, PATH) == [("", "/a b+c")]
    assert _texts(packet, USER_AGENT) == [("", "curl/8")]


@pytest.mark.parametrize(("body", "expected"), [
    ("a=1&b=x%27y", [("a", "1"), ("b", "x'y")]),
    (r'{"a": "x\"y", "n": 5, "b": "\u003cz"}', ["x\"y", "n", "b", "<z"]),
    ("<a>x</a>", ["<a>x</a>"]),
    ('--B\r\nContent-Disposition: form-data; name="t"\r\n\r\nline1\r\nline2\r\n--B--', [("t", "line1\n\nline2")]),
    ('--B\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\n\r\n/etc/x\r\n--B--', ["/etc/x"]),
])
def test_body_formats(body, expected):
    found = _texts(_post(body), BODY)

    assert found == [item if isinstance(item, tuple) else ("", item) for item in expected]


@pytest.mark.parametrize(("text", "expected"), [
    ("%2527", "'"), ("%252527", "%27"), ("%u0027", "'"), ("100%", "100%"), ("%zz", "%zz"),
])
def test_decoding_stops_after_two_rounds(text, expected):
    assert decode_url(text) == expected


def test_prose_boundary():
    words = "kelime " * config.WEB_PROSE_WORD_COUNT

    assert is_prose(words, len(words))
    assert not is_prose(words[7:], len(words) - 7)


def test_samples_are_limited_and_safe_to_print():
    packets = [_get(f"/a?x={i}%1b[2J{'z' * 500}", i, sport=40000 + i) for i in range(15)]
    groups = group_hits(
        DetectionContext(packets).web_requests, lambda request: make_hit(request, request.values[1], 0, "deneme")
    )

    evidence = hit_evidence(groups[(CLIENT, SERVER)])

    assert evidence["request_count"] == 15
    assert len(evidence["sampled_requests"]) == 10
    assert all(sample.isprintable() and len(sample) < 300 for sample in evidence["sampled_requests"])
