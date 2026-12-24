"""IPv6 yönlendirici duyurusu okuyucusu."""
import random
from socket import AF_INET6, inet_pton

import pytest

from modules.app_layer.dns_header import MAX_ADDRESSES
from modules.app_layer.router_advert import RouterAdvert, read_router_advert

MAC = "0a:1b:2c:3d:4e:5f"


def _ip(text: str) -> bytes:
    return inet_pton(AF_INET6, text)


def _prefix(text: str, bits: int = 64) -> bytes:
    return bytes([3, 4, bits, 0xC0]) + bytes(12) + _ip(text)


def _dns(*servers: str) -> bytes:
    return bytes([25, 1 + 2 * len(servers), 0, 0]) + b"\x00\x00\x07\x08" + b"".join(map(_ip, servers))


def _mac(kind: int = 1, mac: str = MAC) -> bytes:
    return bytes([kind, 1]) + bytes.fromhex(mac.replace(":", ""))


def _advert(*options: bytes, lifetime: int = 1800, kind: int = 134, code: int = 0) -> bytes:
    return bytes([kind, code, 0, 0, 64, 0]) + lifetime.to_bytes(2) + bytes(8) + b"".join(options)


FULL = _advert(_prefix("2001:db8:1::"), b"\x05\x01" + bytes(6), _dns("2001:db8::53", "fe80::1"), _mac())


def test_all_fields():
    assert read_router_advert(FULL) == RouterAdvert(
        1800, ("2001:db8:1::/64",), ("2001:db8::53", "fe80::1"), MAC,
    )


def test_advert_without_options():
    assert read_router_advert(_advert(lifetime=0)) == RouterAdvert(0, (), (), None)


def test_several_prefixes_and_dns_options_are_collected():
    parsed = read_router_advert(
        _advert(_prefix("2001:db8:1::"), _dns("fe80::1"), _prefix("fd00::", 48), _dns("fe80::2"))
    )

    assert parsed.prefixes == ("2001:db8:1::/64", "fd00::/48")
    assert parsed.dns_servers == ("fe80::1", "fe80::2")


@pytest.mark.parametrize("message", [
    _advert(_mac(), kind=133), _advert(_mac(), kind=135), _advert(_mac(), code=1),
    b"", b"\x86", b"\x86\x00" + bytes(13), b"\x00" * 40, b"\xff" * 40, b"\x80\x00" * 20,
])
def test_other_messages_are_ignored(message: bytes):
    assert read_router_advert(message) is None


def test_target_mac_option_is_not_the_source():
    assert read_router_advert(_advert(_mac(kind=2))).source_mac is None


def test_first_source_mac_wins():
    assert read_router_advert(_advert(_mac(), _mac(mac="02:00:00:00:00:02"))).source_mac == MAC


def test_malformed_prefix_is_skipped():
    short = bytes([3, 1]) + bytes(6)

    parsed = read_router_advert(_advert(short, _prefix("fd00::", 129), _prefix("fd01::", 128)))

    assert parsed.prefixes == ("fd01::/128",)


def test_zero_length_option_stops_reading():
    """Uzunluğu sıfır olan seçenek ilerlemez; döngü bitmeli, önce okunan kalmalı."""
    parsed = read_router_advert(_advert(_mac(), b"\x05\x00" + bytes(6), _prefix("fd00::")))

    assert (parsed.source_mac, parsed.prefixes) == (MAC, ())


def test_lists_are_limited():
    count = MAX_ADDRESSES + 4
    ips = [f"fd00:{i:x}::" for i in range(1, count + 1)]
    parsed = read_router_advert(_advert(*map(_prefix, ips), _dns(*ips), _mac()))

    assert parsed.prefixes == tuple(f"{ip}/64" for ip in ips[:MAX_ADDRESSES])
    assert parsed.dns_servers == tuple(ips[:MAX_ADDRESSES])
    assert parsed.source_mac == MAC  # sel, arkasındaki seçeneği gizlemez


def test_dns_option_with_partial_address():
    option = bytes([25, 4, 0, 0]) + bytes(4) + _ip("fe80::1") + b"\xff" * 8

    assert read_router_advert(_advert(option)).dns_servers == ("fe80::1",)


def test_every_truncation():
    whole = read_router_advert(FULL)
    results = [read_router_advert(FULL[:size]) for size in range(len(FULL))]

    assert not any(results[:16])
    for cut in results[16:]:
        assert cut.router_lifetime == 1800
        assert cut.prefixes in ((), whole.prefixes)
        assert cut.dns_servers in ((), whole.dns_servers)
        assert cut.source_mac is None


def test_random_bytes_never_raise():
    rng = random.Random(9)
    for _ in range(15_000):
        read_router_advert(rng.randbytes(rng.randint(0, 80)))
        read_router_advert(_advert(rng.randbytes(rng.randint(0, 120))))
        noisy = bytearray(FULL)
        noisy[rng.randrange(16, len(noisy))] = rng.randrange(256)
        read_router_advert(bytes(noisy))
