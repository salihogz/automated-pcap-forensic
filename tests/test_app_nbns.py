"""NetBIOS ad sorgusu ve olumlu yanıtı."""
import random
import struct
from socket import inet_aton

import pytest

from modules.app_layer.dns_header import MAX_ADDRESSES
from modules.app_layer.nbns import NbnsMessage, read_nbns


def _encoded(name: bytes, suffix: int = 0, pad: bytes = b" ") -> bytes:
    raw = name.ljust(15, pad) + bytes([suffix])
    return b"\x20" + b"".join(bytes([0x41 + (b >> 4), 0x41 + (b & 15)]) for b in raw) + b"\x00"


def _query(name: bytes = b"WPAD", flags: int = 0x0110, kind: int = 0x20, encoded: bytes | None = None) -> bytes:
    body = _encoded(name) if encoded is None else encoded
    return struct.pack("!HHHHHH", 0xBEEF, flags, 1, 0, 0, 0) + body + struct.pack("!HH", kind, 1)


def _entries(*ips: str) -> bytes:
    return b"".join(b"\x00\x00" + inet_aton(ip) for ip in ips)


def _response(*ips: str, flags: int = 0x8500, kind: int = 0x20, question: bytes = b"", owner: bytes | None = None):
    data = _entries(*ips)
    return (
        struct.pack("!HHHHHH", 0xBEEF, flags, bool(question), 1, 0, 0) + question
        + (owner or _encoded(b"WPAD")) + struct.pack("!HHIH", kind, 1, 165, len(data)) + data
    )


def test_query():
    assert read_nbns(_query()) == NbnsMessage(0xBEEF, False, "WPAD", ())


def test_positive_response():
    assert read_nbns(_response("192.0.2.66", "192.0.2.67")) == NbnsMessage(
        0xBEEF, True, "WPAD", ("192.0.2.66", "192.0.2.67"),
    )


@pytest.mark.parametrize("owner", [b"\xc0\x0c", _encoded(b"WPAD")])
def test_response_repeating_the_question(owner: bytes):
    """Soruyu yineleyen yanıt standart dışıdır ama sahte yanıt aracı böyle gizlenememeli."""
    question = _encoded(b"WPAD") + b"\x00\x20\x00\x01"

    assert read_nbns(_response("192.0.2.66", question=question, owner=owner)).answer_ips == ("192.0.2.66",)


@pytest.mark.parametrize("message", [
    _response("192.0.2.1", flags=0x8503),          # olumsuz yanıt
    _response("192.0.2.1", flags=0xAD80),          # ad kaydının yanıtı
    _response("192.0.2.1", kind=0x21),             # düğüm durumu
    _response(),                                   # adres yok
    _query(flags=0x2910),                          # ad kaydı
    _query(kind=0x21),
    _query(encoded=b"\x20" + b"Z" * 32 + b"\x00"),  # kodlama dışı harf
    _query(encoded=b"\x20" + b"@" * 32 + b"\x00"),
    b"", b"\x00" * 80, b"\xff" * 80, b" " * 80,
])
def test_other_messages_are_ignored(message: bytes):
    assert read_nbns(message) is None


def test_question_and_answer_counts_are_checked():
    query, response = bytearray(_query()), bytearray(_response("192.0.2.1"))
    query[5] = 0
    response[7] = 0

    assert read_nbns(bytes(query)) is None
    assert read_nbns(bytes(response)) is None
    query[5] = 2
    assert read_nbns(bytes(query)) is None

    question = _encoded(b"WPAD") + b"\x00\x20\x00\x01"
    twice = bytearray(_response("192.0.2.1", question=question * 2))
    twice[5] = 2
    assert read_nbns(bytes(twice)) is None


@pytest.mark.parametrize(("raw", "pad", "expected"), [
    (b"*", b"\x00", "*"),
    (b"MY PC", b" ", "MY PC"),
    (b"ABCDEFGHIJKLMNO", b" ", "ABCDEFGHIJKLMNO"),   # 15 karakter: tür baytı ada karışmaz
    (b"A\x1b[2J", b" ", "A\\x1b[2J"),
    (b"\x01\x02__MSBROWSE__\x02", b" ", "\\x01\\x02__MSBROWSE__\\x02"),
])
def test_name_decoding(raw: bytes, pad: bytes, expected: str):
    assert read_nbns(_query(encoded=_encoded(raw, 0x41, pad))).name == expected


def test_scope_is_not_part_of_the_name():
    assert read_nbns(_query(encoded=_encoded(b"PC")[:-1] + b"\x03lan\x00")).name == "PC"


def test_address_count_is_limited():
    ips = [f"192.0.2.{i}" for i in range(MAX_ADDRESSES + 1)]

    assert read_nbns(_response(*ips)).answer_ips == tuple(ips[:MAX_ADDRESSES])


def test_data_after_the_record_is_not_an_address():
    assert read_nbns(_response("192.0.2.1") + _entries("192.0.2.2")).answer_ips == ("192.0.2.1",)


def test_every_truncation():
    query, response = _query(), _response("192.0.2.1", "192.0.2.2")

    assert all(read_nbns(query[:size]) is None for size in range(len(query)))
    results = [read_nbns(response[:size]) for size in range(len(response))]
    assert {r.answer_ips for r in results if r} == {("192.0.2.1",)}
    assert sum(r is not None for r in results) == 6


def test_random_bytes_never_raise():
    rng = random.Random(6)
    question = _encoded(b"WPAD") + b"\x00\x20\x00\x01"
    seeds = [_query(), _response("192.0.2.1"), _response("192.0.2.1", question=question, owner=b"\xc0\x0c")]
    for _ in range(15_000):
        noisy = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 5)):
            noisy[rng.randrange(len(noisy))] = rng.randrange(256)
        read_nbns(bytes(noisy))
        read_nbns(rng.randbytes(rng.randint(0, 90)))
        read_nbns(b"\x00\x01\x85\x00\x00\x01\x00\x01\x00\x00\x00\x00\x20" + rng.randbytes(60))
