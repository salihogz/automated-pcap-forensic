# tests/test_app_snmp.py
"""SNMP v1/v2c okuyucusu."""
import random

import pytest

from modules.app_layer.snmp import SnmpMessage, read_snmp


def _tlv(tag: int, content: bytes) -> bytes:
    size = len(content)
    if size < 0x80:
        return bytes([tag, size]) + content
    return bytes([tag, 0x82]) + size.to_bytes(2) + content


def _snmp(community: bytes = b"public", operation: int = 0xA0, version: int = 1, *, request: bytes = b"\x12\x34",
          error: int = 0, varbinds: bytes = b"") -> bytes:
    pdu = _tlv(2, request) + _tlv(2, bytes([error])) + _tlv(2, b"\x00") + _tlv(0x30, varbinds)
    return _tlv(0x30, _tlv(2, bytes([version])) + _tlv(4, community) + _tlv(operation, pdu))


def test_get():
    assert read_snmp(_snmp()) == SnmpMessage("2c", "GET", True, 0x1234, None)


def test_response_with_error():
    assert read_snmp(_snmp(operation=0xA2, version=0, error=2)) == SnmpMessage("1", "RESPONSE", True, 0x1234, 2)


@pytest.mark.parametrize(("tag", "operation"), [(0xA1, "GETNEXT"), (0xA3, "SET"), (0xA5, "GETBULK"), (0xA7, "TRAP")])
def test_operations(tag: int, operation: str):
    message = read_snmp(_snmp(operation=tag))

    assert (message.operation, message.error_status) == (operation, None)


@pytest.mark.parametrize(("community", "expected"), [
    (b"private", True), (b"PUBLIC", True), (b"", False), (b"publicx", False), (b"k7!rahasia", False),
    (b"p" * 200, False),
])
def test_default_community(community: bytes, expected: bool):
    assert read_snmp(_snmp(community)).is_default_community is expected


def test_community_is_never_kept():
    assert "k7!rahasia" not in repr(read_snmp(_snmp(b"k7!rahasia")))
    assert "public" not in repr(read_snmp(_snmp()))


def test_v1_trap_has_no_request_id():
    trap = _tlv(0x30, _tlv(2, b"\x00") + _tlv(4, b"public") + _tlv(0xA4, _tlv(6, b"\x2b\x06")))

    assert read_snmp(trap) == SnmpMessage("1", "TRAP", True, None, None)


def test_fragmented_large_response_is_still_read():
    """IP parçalanınca yalnız ilk parça gelir; uzunluk alanı eldeki veriyi aşar."""
    message = _snmp(operation=0xA2, varbinds=b"\x00" * 3000)[:1472]

    assert read_snmp(message) == SnmpMessage("2c", "RESPONSE", True, 0x1234, 0)


@pytest.mark.parametrize("message", [
    b"", b"\x30\x80" + b"\x00" * 20, _snmp(version=3), _snmp(operation=0x30), b"\x00" * 60, b"\x30\x84" + b"\xff" * 20,
])
def test_foreign_messages(message: bytes):
    assert read_snmp(message) is None


def test_oversized_integer_is_not_read():
    assert read_snmp(_snmp(request=b"\x01" * 9)).request_id is None


def test_truncated_and_random_input_never_raises():
    message = _snmp()
    for size in range(len(message)):
        assert isinstance(read_snmp(message[:size]), SnmpMessage | None)
    rng = random.Random(1)
    for _ in range(20_000):
        changed = bytearray(message)
        for _ in range(3):
            changed[rng.randrange(len(changed))] = rng.randrange(256)
        read_snmp(bytes(changed))
