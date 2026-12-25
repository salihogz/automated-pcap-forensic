# tests/test_rogue_dhcp.py
"""Sahte DHCP sunucusu kuralı: SEC-ROGUE-DHCP-001. DHCPv6 okunmadığı için IPv6 testi yoktur."""
import random

import pytest

import config
from modules.app_layer.dhcp import DhcpMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.rogue_dhcp import detect_rogue_dhcp

T0 = 1_700_000_000.0
SERVER, ROGUE = "192.168.1.1", "192.168.1.66"
CLIENT_MAC = "aa:00:00:00:00:10"
WINDOW = config.ROGUE_DHCP_TIME_WINDOW_SECONDS


def _lease(offset=0.0, server=SERVER, router=SERVER, dns=(SERVER,), *, kind="OFFER", mac=CLIENT_MAC, xid=7,
           ip="192.168.1.100", src=None, server_id="", route_gateways=(), proxy_url="", **overrides) -> PacketInfo:
    message = DhcpMessage(
        message_type=kind, transaction_id=xid, client_mac=mac, your_ip=ip,
        server_id=server if server_id == "" else server_id, requested_ip=None, router=router,
        dns_servers=tuple(dns), hostname="", route_gateways=route_gateways, proxy_url=proxy_url,
    )
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": src or server, "dst_ip": "255.255.255.255", "is_ipv6": False,
        "network_protocol": "IPv4", "transport_protocol": "UDP", "application_protocol": "DHCP", "length": 342,
        "src_port": 67, "dst_port": 68, "tcp_flags": None, "app": message,
    }
    return PacketInfo(**(fields | overrides))


def _rogue(offset=1.0, router=ROGUE, dns=(ROGUE,), **overrides) -> PacketInfo:
    return _lease(offset, ROGUE, router, dns, **({"ip": "192.168.1.200"} | overrides))


def _findings(*packets) -> list[ThreatFinding]:
    return detect_rogue_dhcp(DetectionContext(list(packets)))


def test_evidence_is_complete():
    other = {"mac": "aa:00:00:00:00:11", "xid": 8}
    packets = [_lease(), _rogue(1), _lease(20, **other), _rogue(21, **other)]
    random.Random(1).shuffle(packets)

    [finding] = _findings(*packets)

    assert (finding.source, finding.destination, finding.timestamp) == (ROGUE, None, T0 + 1)
    assert finding.severity is ThreatSeverity.HIGH
    assert finding.evidence == {
        "rogue_server_count": 1, "conflicting_fields": ["DNS sunucusu", "ağ geçidi"],
        "offered_router": ROGUE, "offered_dns_servers": [ROGUE],
        "known_dhcp_server": SERVER, "known_dhcp_router": SERVER, "known_dns_servers": [SERVER],
        "affected_client_count": 2, "first_seen_epoch": T0 + 1, "last_seen_epoch": T0 + 21,
        "sampled_sources": [ROGUE],
    }


def test_only_dns_differs_is_medium():
    [finding] = _findings(_lease(), _rogue(router=SERVER))

    assert finding.severity is ThreatSeverity.MEDIUM
    assert finding.evidence["conflicting_fields"] == ["DNS sunucusu"]


@pytest.mark.parametrize("overrides", [
    {"router": SERVER, "dns": (SERVER,)},  # yedekli sunucu
    {"router": None, "dns": ()},  # ayar vermeyen sunucu
    {"ip": None},  # ağdan kurulum sunucusu adres vermez
    {"kind": "NAK"},
])
def test_compatible_second_server_is_silent(overrides):
    assert _findings(_lease(), _rogue(**overrides)) == []


def test_same_list_in_another_order_is_silent():
    pair = (SERVER, "192.168.1.2")
    assert _findings(_lease(dns=pair), _rogue(router=SERVER, dns=pair[::-1])) == []


@pytest.mark.parametrize(("known", "offered", "field", "severity"), [
    ((SERVER,), (ROGUE, SERVER), "DNS sunucusu", "MEDIUM"),
    ((SERVER,), (SERVER, ROGUE), "ek DNS sunucusu", "LOW"),
    ((ROGUE, SERVER), (SERVER,), "ek DNS sunucusu", "LOW"),  # yarışı sahte sunucu kazandı
])
def test_foreign_dns_next_to_the_real_one_is_found(known, offered, field, severity):
    """Eskiden bir ortak adres yetiyordu; istemci ise listenin başındakini kullanır (2. denetim H7)."""
    [finding] = _findings(_lease(dns=known), _rogue(router=SERVER, dns=offered))

    assert (finding.evidence["conflicting_fields"], finding.severity.value) == ([field], severity)


@pytest.mark.parametrize(("setting", "field", "key"), [
    ({"route_gateways": (ROGUE,)}, "statik rota", "route_gateways"),
    ({"proxy_url": f"http://{ROGUE}/wpad.dat"}, "vekil sunucu ayarı (WPAD)", "proxy_urls"),
])
def test_added_route_or_proxy_is_found(setting, field, key):
    """TunnelVision ve WPAD: ağ geçidi ve DNS aynı kalır, trafik yine saldırgana gider."""
    same = {"router": SERVER, "dns": (SERVER,)}
    [finding] = _findings(_lease(), _rogue(**same, **setting))
    assert (finding.evidence["conflicting_fields"], finding.severity) == ([field], ThreatSeverity.MEDIUM)
    assert ROGUE in finding.evidence[key][0]
    # Sunucular bu ayarı yalnız isteyen istemciye verir: başka istemcide yokluğu zayıf kanıttır.
    [finding] = _findings(_lease(), _rogue(mac="aa:00:00:00:00:11", xid=8, **same, **setting))
    assert finding.severity is ThreatSeverity.LOW
    [finding] = _findings(_lease(**setting), _rogue(**same))
    assert finding.severity is ThreatSeverity.LOW and ROGUE in finding.evidence[key][0]


def test_shared_route_and_proxy_are_silent():
    setting = {"route_gateways": ("192.168.1.9",), "proxy_url": "http://wpad.sirket/wpad.dat"}
    same = {"router": SERVER, "dns": (SERVER,)}
    assert _findings(_lease(**setting), _rogue(**same, **setting)) == []
    # Rotanın durağı zaten ağ geçidinin kendisi.
    assert _findings(_lease(), _rogue(**same, route_gateways=(SERVER,))) == []
    # İsteyen istemciye verilen ayar, istemeyen istemciye verilen eski yanıtla çelişmez.
    assert _findings(_lease(**setting), _rogue(mac="aa:00:00:00:00:11", xid=8, **same)) == []


def test_other_network_behind_relay_is_silent():
    assert _findings(_lease(), _rogue(ip="10.0.5.20", mac="aa:00:00:00:00:11", xid=8)) == []


def test_one_server_for_many_networks_is_silent():
    packets = [
        _lease(i, router=f"10.0.{i}.1", ip=f"10.0.{i}.20", mac=f"aa:00:00:00:00:{i:02x}", xid=i) for i in range(20)
    ]

    assert _findings(*packets) == []


def test_same_request_answered_from_another_network_is_found():
    """Sahte sunucu kendi uydurduğu ağdan adres verir; isteğin aynı olması yeter."""
    assert len(_findings(_lease(), _rogue(ip="10.66.0.5"))) == 1


def test_same_network_is_enough_without_the_same_request():
    assert len(_findings(_lease(), _rogue(mac="aa:00:00:00:00:11", xid=8))) == 1


def test_relay_address_is_not_the_server():
    """İki röle aynı sunucuyu taşır; paketin kaynağı farklı olsa da sunucu tektir."""
    assert _findings(_lease(src="10.0.0.1"), _lease(1, router="192.168.1.254", src="10.0.0.2")) == []


def test_missing_server_id_falls_back_to_packet_source():
    [finding] = _findings(_lease(), _rogue(server_id=None))

    assert finding.source == ROGUE


def test_window_end_is_exclusive():
    assert _findings(_lease(), _rogue(WINDOW)) == []
    assert len(_findings(_lease(), _rogue(WINDOW - 0.5))) == 1


def test_known_server_answering_later_is_not_the_suspect():
    """Sahte sunucu yarışı kazanır; önce yanıt vermesi onu meşru yapmaz."""
    packets = [_lease(0, xid=1), _rogue(100, xid=2), _lease(100.5, xid=2)]

    [finding] = _findings(*packets)

    assert finding.source == ROGUE


def test_redundant_pair_and_one_rogue_is_one_finding():
    packets = [_lease(), _lease(0.1, "192.168.1.2"), _rogue(), _rogue(2, kind="ACK")]

    [finding] = _findings(*packets)

    assert finding.evidence["rogue_server_count"] == 1


def test_client_messages_are_ignored():
    assert _findings(_lease(), _rogue(kind="REQUEST")) == []


def test_packets_without_time_are_ignored():
    assert _findings(_lease(), _rogue(epoch_time=0.0)) == []
