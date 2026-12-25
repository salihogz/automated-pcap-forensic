# tests/test_audit3.py
"""3. bağımsız denetimin bulguları: yeni düzeltmelerin açtığı kaçış yolları ve yanlış alarmlar."""
from dataclasses import replace

import pytest

import config
from modules.app_layer.reader import AppReader, TlsHandshake
from modules.app_layer.stratum import read_stratum
from modules.models import PacketInfo, ThreatSeverity
from modules.threat_detector import ThreatDetector
from tests import test_arp_spoofing as arp
from tests import test_command_injection as web
from tests import test_detection_accuracy as accuracy
from tests import test_path_traversal as traversal
from tests import test_tcp_dos as dos
from tests.test_app_tls import client_hello, record, server_name
from tests.test_cleartext_logins import C, S, _findings, _talk

PUBLIC, PRIVATE = "93.184.216.34", "192.168.1.20"


def _packet(payload_app, src, sport, dst, dport, offset=0.0):
    return PacketInfo(
        1, 1_700_000_000.0 + offset, src, dst, False, "IPv4", "TCP", None, 200, sport, dport, "PA", app=payload_app
    )


@pytest.mark.parametrize("port", [23, 2323, 143])
def test_choosing_a_login_port_does_not_hide_a_web_attack(port):
    """23 portuna giden her yazı Telnet tuşu sayılıyor, HTTP okuyucusu hiç çalışmıyordu."""
    body = b"\r\na1 LOGIN x y" if port == 143 else b""
    request = b"GET /ping?ip=1;cat+/etc/passwd HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n%b" % (len(body), body)

    assert [f.severity for f in _findings(_talk(port, (C, request)), "SEC-CMDI-001")] == [ThreatSeverity.MEDIUM]


def test_choosing_the_telnet_port_does_not_hide_a_miner_or_tls():
    login = b'{"id":1,"method":"mining.subscribe","params":[]}\n'
    assert _findings(_talk(23, (C, login), server=PUBLIC), "SEC-CRYPTOMINING-001")

    hello = record(client_hello(server_name(b"a.example")))
    [packet] = _talk(23, (C, hello))
    assert isinstance(packet.app, TlsHandshake)


def test_split_request_on_the_telnet_port_is_still_joined():
    request = b"GET /ping?ip=1;cat+/etc/passwd HTTP/1.1\r\nHost: a\r\n\r\n"
    assert _findings(_talk(23, (C, request[:30]), (C, request[30:])), "SEC-CMDI-001")


@pytest.mark.parametrize("answer", [
    b'{"id":1,"jsonrpc":"2.0","error":null,"result":{"id":"x","status":"OK"}}\n', b'{"id":1,"result":true}\n',
])
def test_answered_call_exposes_a_pool_inside_the_network(answer):
    call = read_stratum(b'{"id":1,"method":"eth_submitLogin","params":["x"]}\n')
    packets = [
        _packet(call, PUBLIC, 40000, PRIVATE, 4444),
        _packet(read_stratum(answer), PRIVATE, 4444, PUBLIC, 40000, 1),
    ]

    assert _findings(packets, "SEC-CRYPTOMINING-001")
    assert not _findings(packets[:1], "SEC-CRYPTOMINING-001")


def test_plain_json_rpc_answer_is_not_mining():
    packets = [_packet(read_stratum(b'{"id":1,"result":true}\n'), PRIVATE, 8545, "192.168.1.9", 40000)]
    assert not _findings(packets, "SEC-CRYPTOMINING-001")


@pytest.mark.parametrize("payload", [
    b"Subject: x\r\n\r\nplease login to your account\r\n", b"Merhaba\r\nplease login to account\r\n",
    b"a1 LOGIN {3}\r\n",
])
def test_imap_text_that_carries_no_password(payload):
    assert not _findings(_talk(143, (C, payload), (S, b"a1 NO\r\n")))


@pytest.mark.parametrize("lines", [
    [(C, b"a1 LOGIN {3}\r\n"), (S, b"+ devam\r\n"), (C, b"ali {7}\r\n")],
    [(C, b"a1 CAPABILITY\r\na2 LOGIN ali Gizli99\r\n")],
    [(C, b"a1 LOGIN {3+}\r\nali {7+}\r\nGizli99\r\n")],
    [(C, b'a1 LOGIN ali "Gizli 99"\r\n')],
])
def test_imap_literal_and_pipelined_passwords(lines):
    assert len(_findings(_talk(143, *lines))) == 1


def test_cancelled_authentication_sent_no_password():
    lines = [(C, b"AUTH LOGIN\r\n"), (S, b"334 VXNlcm5hbWU6\r\n"), (C, b"*\r\n")]
    assert not _findings(_talk(587, *lines))

    [finding] = _findings(_talk(587, *lines, (C, b"AUTH PLAIN\r\n"), (S, b"334 \r\n"), (C, b"AGFsaQ==\r\n")))
    assert finding.evidence["request_count"] == 1


def test_telnet_prompt_followed_by_an_option_request():
    assert _findings(_talk(23, (S, b"Password: \xff\xfb\x01"), (C, b"G"))) != []


def test_names_the_scanner_sent_to_itself_do_not_lower_the_sweep():
    """Tarayan makine hedeflerini içeren DNS yanıtını kendisi yollayınca HIGH, LOW oluyordu."""
    packets = [
        replace(packet, src_ip=accuracy.CLIENT, dst_ip="192.168.1.99") if packet.dns_is_response else packet
        for packet in accuracy._outage()
    ]
    [finding] = accuracy._findings(packets, "SEC-HOST-SWEEP-001")
    assert finding.severity is ThreatSeverity.HIGH


def _as_ipv6(packet: PacketInfo) -> PacketInfo:
    src, dst = (f"2001:db8::{ip.replace('.', ':')}" for ip in (packet.src_ip, packet.dst_ip))
    return replace(
        packet, src_ip=src, dst_ip=dst,
        is_ipv6=True, network_protocol="IPv6", length=packet.length + 20,
    )


def test_idle_pool_over_ipv6_is_also_low():
    [finding] = dos._slows([_as_ipv6(packet) for packet in dos._pool()])
    assert finding.severity is ThreatSeverity.LOW
    [attack] = dos._slows([_as_ipv6(packet) for packet in dos._pool(later=[("A", 90)])])
    assert attack.severity is ThreatSeverity.MEDIUM


def test_node_asking_for_the_shared_address_gives_a_single_finding():
    """Devreden düğüm adresi kendi IP'siyle sorunca 1 MEDIUM yerine 1 LOW + 2 MEDIUM çıkıyordu."""
    packets = [
        *arp._failover(),
        arp._arp(arp.HOLD * 1.9, arp.ATTACKER, arp.ATTACKER_MAC, is_reply=False, target=arp.SHARED),
        arp._arp(arp.HOLD * 0.9, arp.GATEWAY, arp.GATEWAY_MAC, is_reply=False, target=arp.SHARED),
    ]
    assert [f.severity for f in arp._findings(packets)] == [ThreatSeverity.MEDIUM]


@pytest.mark.parametrize("packet", [
    web._get("/x?n=%7B%7B7*7*7%7D%7D"), web._get("/x?n=%7B%7Bconfig.items()%7D%7D"),
    web._get("/x?n=%7B%7B()%7Cattr('__class__')%7D%7D"), web._post('{"n":"{{x.__globals__[1]}}"}'),
    web._typed("%{#context['com.opensymphony'].addHeader('a',1)}.multipart/form-data"),
    web._post('--b\r\nContent-Disposition: form-data; name="class.module.classLoader.x"\r\n\r\n.jsp\r\n--b--'),
])
def test_more_framework_attacks(packet):
    assert [f.severity for f in web._findings([packet])] == [ThreatSeverity.MEDIUM]


def test_python_source_in_a_body_is_only_low():
    packets = [web._post('{"content":"return f.__globals__[name]"}'), web._reply(200, 1)]
    assert [f.severity for f in web._findings(packets)] == [ThreatSeverity.LOW]


@pytest.mark.parametrize("src", ["192.168.1.10", "93.184.217.9"])
def test_inside_machine_probing_many_servers_is_the_scanner(src):
    count = config.SENSITIVE_PROBE_THRESHOLD
    packets = [traversal._get("/.env", i, src=src, dst=f"93.184.216.{i + 1}") for i in range(count)]

    [finding] = traversal._findings(packets)
    expected = ThreatSeverity.MEDIUM if src.startswith("192") else ThreatSeverity.INFO
    assert (finding.severity, finding.source) == (expected, src)

    assert [f.severity for f in traversal._findings(packets[1:])] == [ThreatSeverity.INFO]


def test_password_in_the_content_type_is_not_stored():
    request = b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Type: %{(#a=1).(password=Gizli99)}\r\n\r\n"
    packets = _talk(80, (C, request))
    assert "Gizli99" not in f"{packets}{ThreatDetector().detect(packets)}"


def test_reader_still_answers_none_for_unknown_mail_text():
    assert AppReader().read_tcp("10.0.0.1", 40000, "10.0.0.2", 143, 1, b"selam\r\n") is None
