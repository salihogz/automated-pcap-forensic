"""DHCPv4 okuyucusu."""
import random
import time
from socket import inet_aton

import pytest

from modules.app_layer.dhcp import DhcpMessage, read_dhcp
from modules.app_layer.dns_header import MAX_ADDRESSES

MAC = "0a:1b:2c:3d:4e:5f"


def _option(code: int, value: bytes) -> bytes:
    return bytes([code, len(value)]) + value


def _ips(*ips: str) -> bytes:
    return b"".join(map(inet_aton, ips))


def _dhcp(options: bytes, *, operation: int = 2, your_ip: str = "0.0.0.0", sname: bytes = b"", file: bytes = b"",
          hardware: bytes = b"\x01\x06", cookie: bytes = b"\x63\x82\x53\x63") -> bytes:
    return (
        bytes([operation]) + hardware + b"\x00" + b"\xca\xfe\xba\xbe" + bytes(8) + inet_aton(your_ip) + bytes(8)
        + bytes.fromhex(MAC.replace(":", "")) + bytes(10) + sname.ljust(64, b"\x00") + file.ljust(128, b"\x00")
        + cookie + options
    )


OFFER = _dhcp(
    _option(53, b"\x02") + _option(54, _ips("192.0.2.1")) + b"\x00" + _option(3, _ips("192.0.2.254", "192.0.2.253"))
    + _option(6, _ips("192.0.2.53", "198.51.100.53")) + b"\xff",
    your_ip="192.0.2.100",
)


def test_offer_fields():
    assert read_dhcp(OFFER) == DhcpMessage(
        "OFFER", 0xCAFEBABE, MAC, "192.0.2.100", "192.0.2.1", None, "192.0.2.254",
        ("192.0.2.53", "198.51.100.53"), "",
    )


def test_request_fields():
    message = _dhcp(_option(53, b"\x03") + _option(50, _ips("192.0.2.100")) + _option(12, b"KASA-1\x00") + b"\xff",
                    operation=1)

    assert read_dhcp(message) == DhcpMessage(
        "REQUEST", 0xCAFEBABE, MAC, None, None, "192.0.2.100", None, (), "KASA-1",
    )


def test_message_type_names():
    names = [read_dhcp(_dhcp(_option(53, bytes([kind])))).message_type for kind in range(1, 9)]

    assert names == ["DISCOVER", "OFFER", "REQUEST", "DECLINE", "ACK", "NAK", "RELEASE", "INFORM"]


@pytest.mark.parametrize("message", [
    _dhcp(_option(12, b"bootp") + b"\xff"),         # mesaj tipi yok: BOOTP
    _dhcp(_option(53, b"\x00")), _dhcp(_option(53, b"\x09")), _dhcp(_option(53, b"")),
    _dhcp(_option(53, b"\x02"), operation=3), _dhcp(_option(53, b"\x02"), operation=0),
    _dhcp(_option(53, b"\x02"), hardware=b"\x20\x06"), _dhcp(_option(53, b"\x02"), hardware=b"\x01\x10"),
    _dhcp(_option(53, b"\x02"), cookie=b"\x63\x82\x53\x64"),
    _dhcp(b"\xff\x00" + _option(53, b"\x02")),        # bitişten sonrası seçenek değildir
    b"", b"\x00" * 300, b"\xff" * 300, b"\x01\x01\x06\x00" * 80,
])
def test_other_messages_are_ignored(message: bytes):
    assert read_dhcp(message) is None


@pytest.mark.parametrize(("overload", "expected"), [
    (1, ("192.0.2.66", ())), (2, (None, ("192.0.2.67",))), (3, ("192.0.2.66", ("192.0.2.67",))), (0, (None, ())),
])
def test_options_hidden_in_file_and_server_name(overload: int, expected: tuple):
    message = _dhcp(
        _option(53, b"\x05") + _option(52, bytes([overload])) + b"\xff",
        file=_option(3, _ips("192.0.2.66")) + b"\xff", sname=_option(6, _ips("192.0.2.67")) + b"\xff",
    )
    parsed = read_dhcp(message)

    assert (parsed.router, parsed.dns_servers) == expected


def test_file_is_not_read_without_overload():
    message = _dhcp(_option(53, b"\x05") + b"\xff", file=_option(3, _ips("192.0.2.66")))

    assert read_dhcp(message).router is None


def test_split_option_is_joined():
    message = _dhcp(_option(53, b"\x05") + _option(6, b"\xc0\x00") + _option(6, b"\x02\x35") + b"\xff")

    assert read_dhcp(message).dns_servers == ("192.0.2.53",)


def test_address_count_is_limited():
    ips = [f"192.0.2.{i}" for i in range(MAX_ADDRESSES + 4)]

    assert read_dhcp(_dhcp(_option(53, b"\x05") + _option(6, _ips(*ips)))).dns_servers == tuple(ips[:MAX_ADDRESSES])


def test_hostname_is_escaped_and_bounded():
    escaped = read_dhcp(_dhcp(_option(53, b"\x01") + _option(12, b"pc\x1b[0m\r\n")))
    long = read_dhcp(_dhcp(_option(53, b"\x01") + _option(12, b"a" * 200) * 5))

    assert escaped.hostname == "pc\\x1b[0m\\x0d\\x0a"
    assert long.hostname == "a" * 255


def test_every_truncation():
    results = [read_dhcp(OFFER[:size]) for size in range(len(OFFER))]
    whole = read_dhcp(OFFER)

    assert not any(results[:243])
    assert all(results[243:])
    for cut in results[243:]:
        assert cut.router in (None, whole.router)
        assert cut.dns_servers in ((), whole.dns_servers)


def test_random_bytes_never_raise():
    rng = random.Random(8)
    for _ in range(10_000):
        noisy = bytearray(OFFER)
        for _ in range(rng.randint(1, 6)):
            noisy[rng.randrange(236, len(noisy))] = rng.randrange(256)
        read_dhcp(bytes(noisy))
        read_dhcp(rng.randbytes(rng.randint(0, 300)))
        read_dhcp(_dhcp(_option(53, b"\x01") + _option(52, b"\x03") + rng.randbytes(40),
                        file=rng.randbytes(128), sname=rng.randbytes(64)))


def test_largest_hostile_message_is_cheap():
    message = _dhcp(_option(53, b"\x01") + _option(12, b"a") * 21_000)

    start = time.perf_counter()

    assert read_dhcp(message).hostname == "a" * 255
    assert time.perf_counter() - start < 0.5


def _route(prefix: str, bits: int, gateway: str) -> bytes:
    return bytes([bits]) + inet_aton(prefix)[: (bits + 7) // 8] + inet_aton(gateway)


@pytest.mark.parametrize("code", [121, 249])
def test_static_route_gateways(code):
    routes = _route("0.0.0.0", 1, "192.0.2.66") + _route("10.1.2.0", 23, "192.0.2.67")
    routes += _route("10.9.0.0", 16, "0.0.0.0")
    message = read_dhcp(_dhcp(_option(53, b"\x02") + _option(code, routes + routes) + b"\xff"))
    assert message.route_gateways == ("192.0.2.66", "192.0.2.67")


@pytest.mark.parametrize("value", [b"\x00", b"\x18\x0a\x01", b"\x21" + bytes(9), b"\xff" * 40])
def test_broken_routes_are_ignored(value):
    assert read_dhcp(_dhcp(_option(53, b"\x02") + _option(121, value) + b"\xff")).route_gateways == ()


def test_proxy_url_is_escaped():
    message = read_dhcp(_dhcp(_option(53, b"\x05") + _option(252, b"http://192.0.2.66/\x1b[2Jw.dat\x00") + b"\xff"))
    assert message.proxy_url == "http://192.0.2.66/\\x1b[2Jw.dat"
