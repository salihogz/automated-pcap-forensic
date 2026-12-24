"""ARP okuyucusu."""
import random
from socket import inet_aton

import pytest

from modules.app_layer.arp import ArpMessage, read_arp

SENDER, TARGET = "0a:1b:2c:3d:4e:5f", "de:ad:be:ef:00:01"


def _arp(operation: int = 1, sender_ip: str = "192.0.2.1", target_ip: str = "192.0.2.2",
         prefix: bytes = b"\x00\x01\x08\x00\x06\x04") -> bytes:
    return (
        prefix + operation.to_bytes(2) + bytes.fromhex(SENDER.replace(":", "")) + inet_aton(sender_ip)
        + bytes.fromhex(TARGET.replace(":", "")) + inet_aton(target_ip)
    )


@pytest.mark.parametrize(("operation", "is_reply"), [(1, False), (2, True)])
def test_fields(operation: int, is_reply: bool):
    assert read_arp(_arp(operation)) == ArpMessage(
        is_reply, SENDER, "192.0.2.1", TARGET, "192.0.2.2", is_gratuitous=False,
    )


@pytest.mark.parametrize("operation", [1, 2])
def test_gratuitous_can_be_request_or_reply(operation: int):
    assert read_arp(_arp(operation, "192.0.2.1", "192.0.2.1")).is_gratuitous


def test_address_probe_is_not_gratuitous():
    assert not read_arp(_arp(1, "0.0.0.0", "192.0.2.1")).is_gratuitous
    assert not read_arp(_arp(1, "0.0.0.0", "0.0.0.0")).is_gratuitous


def test_ethernet_padding_is_ignored():
    assert read_arp(_arp() + b"\xff" * 18) == read_arp(_arp())


@pytest.mark.parametrize("packet", [
    _arp(0), _arp(3), _arp(0x0101), _arp(0x0102),
    _arp(prefix=b"\x00\x06\x08\x00\x06\x04"),  # başka donanım
    _arp(prefix=b"\x00\x01\x86\xdd\x06\x04"),  # başka protokol
    _arp(prefix=b"\x00\x01\x08\x00\x08\x04"),
    _arp(prefix=b"\x00\x01\x08\x00\x06\x10"),
    b"", b"\x00" * 46, b"\xff" * 46, b"\x45\x00" * 20,
])
def test_other_packets_are_ignored(packet: bytes):
    assert read_arp(packet) is None


def test_every_truncation_is_rejected():
    assert all(read_arp(_arp()[:size]) is None for size in range(28))
    assert len(_arp()) == 28


def test_random_bytes_never_raise():
    rng = random.Random(7)
    for _ in range(10_000):
        read_arp(rng.randbytes(rng.randint(0, 60)))
        read_arp(b"\x00\x01\x08\x00\x06\x04\x00" + rng.randbytes(rng.randint(0, 40)))
