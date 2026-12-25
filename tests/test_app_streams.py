"""El sıkışma birleştirici: parçalanma, sıra, yeniden iletim ve bellek sınırları."""
import random
import time

import pytest

from modules.app_layer import streams
from modules.app_layer.streams import MAX_STREAM_BYTES, HandshakeAssembler
from modules.app_layer.tls import read_certificate, read_client_hello, read_server_hello
from tests.test_app_tls import (
    certificate,
    client_hello,
    extension,
    leaf,
    message,
    name,
    record,
    server_hello,
    server_name,
)

KEY = ("10.0.0.5", 50000, "203.0.113.9", 443)
CLIENT = client_hello(server_name(b"a.example"), extension(51, bytes(range(250)) * 6))
SERVER = server_hello() + certificate(leaf(), leaf(subject=name(b"Ara")))
SERVER_STREAM = record(server_hello()) + record(SERVER[len(server_hello()):]) + record(message(14, b""))


def split(data: bytes, size: int, start: int = 1000) -> list[tuple[int, bytes]]:
    return [((start + at) % 2**32, data[at:at + size]) for at in range(0, len(data), size)]


def feed_all(assembler: HandshakeAssembler, segments: list[tuple[int, bytes]], key: object = KEY) -> list[bytes]:
    results = (assembler.feed(key, seq, payload) for seq, payload in segments)
    return [result for result in results if result is not None]


def held_bytes(assembler: HandshakeAssembler) -> int:
    """Birleştiricinin o an sakladığı yük miktarı."""
    active = sum(
        len(item.handshake) + sum(map(len, item.segments.pending.values())) for item in assembler._active.values()
    )
    return active + sum(len(data) for items in assembler._waiting.values() for _, data in items)


def test_single_segment_hello_is_returned_at_once_and_released():
    assembler = HandshakeAssembler()

    assert assembler.feed(KEY, 1, record(CLIENT)) == CLIENT
    assert held_bytes(assembler) == 0


@pytest.mark.parametrize("size", [1, 4, 5, 6, 7, 536, 1460])
def test_hello_and_certificate_split_into_segments(size: int):
    assert feed_all(HandshakeAssembler(), split(record(CLIENT), size)) == [CLIENT]
    assert feed_all(HandshakeAssembler(), split(SERVER_STREAM, size)) == [SERVER]


def test_output_feeds_all_readers():
    hello, = feed_all(HandshakeAssembler(), split(record(CLIENT), 700))
    flight, = feed_all(HandshakeAssembler(), split(SERVER_STREAM, 100))

    assert read_client_hello(hello).sni == "a.example"
    assert read_server_hello(flight).negotiated_version == "TLS 1.2"
    assert read_certificate(flight).subject_cn == "site.example"


def test_any_order_and_duplicates_give_the_same_result():
    generator = random.Random(4)
    for _ in range(300):
        segments = split(SERVER_STREAM, generator.choice((150, 250, 400)))
        first, rest = segments[0], segments[1:] + generator.choices(segments, k=2)
        generator.shuffle(rest)

        assert feed_all(HandshakeAssembler(), [first, *rest]) == [SERVER]


def test_start_arriving_last():
    segments = split(record(CLIENT), 600)

    assert feed_all(HandshakeAssembler(), segments[::-1]) == [CLIENT]


def test_overlapping_segments():
    data = record(CLIENT)
    segments = [(0, data[:500]), (900, data[900:]), (300, data[300:1000])]

    assert feed_all(HandshakeAssembler(), segments) == [CLIENT]


def test_segment_reaching_back_before_the_start():
    data = record(CLIENT)
    segments = [(100, data[:500]), (90, b"x" * 10 + data[:900]), (1000, data[900:])]

    assert feed_all(HandshakeAssembler(), segments) == [CLIENT]


def test_first_copy_of_a_byte_wins():
    """Sonradan gelen farklı kopya, görülmüş kanıtı değiştiremez."""
    data = record(CLIENT)
    segments = [(0, data[:500]), (0, record(b"\x01" + b"X" * 494)), (500, data[500:])]

    assert feed_all(HandshakeAssembler(), segments) == [CLIENT]


def test_longer_copy_replaces_a_waiting_piece():
    data = record(CLIENT)
    segments = [(0, data[:500]), (600, data[600:610]), (600, data[600:]), (600, data[600:610]), (500, data[500:600])]

    assert feed_all(HandshakeAssembler(), segments) == [CLIENT]


def test_sequence_number_wraps():
    segments = split(record(CLIENT), 500, start=2**32 - 700)

    assert feed_all(HandshakeAssembler(), segments) == [CLIENT]
    assert feed_all(HandshakeAssembler(), [segments[0], *segments[:0:-1]]) == [CLIENT]


def test_result_is_given_once_even_if_retransmitted():
    segments = split(record(CLIENT), 600)

    assert feed_all(HandshakeAssembler(), segments + segments) == [CLIENT]


def test_reused_connection_gives_a_new_result():
    second = client_hello(server_name(b"b.example"))
    assembler = HandshakeAssembler()

    assert feed_all(assembler, [*split(record(CLIENT), 600), (90_000, record(second))]) == [CLIENT, second]
    assembler.feed("yarim", 1, record(CLIENT)[:100])
    assert assembler.feed("yarim", 90_000, record(second)) == second


def test_directions_do_not_mix():
    assembler = HandshakeAssembler()
    results = []
    for (client_seq, client), (server_seq, server) in zip(
        split(record(CLIENT), 600), split(SERVER_STREAM, 400), strict=False
    ):
        results += feed_all(assembler, [(client_seq, client)], "istemci")
        results += feed_all(assembler, [(server_seq, server)], "sunucu")

    assert CLIENT in results


def test_tls13_server_hello_does_not_wait_for_a_certificate():
    hello = server_hello(extension(43, b"\x03\x04"))

    assert HandshakeAssembler().feed(KEY, 1, record(hello)) == hello


def test_resumed_session_returns_server_hello_alone():
    payload = record(server_hello()) + record(b"\x01", kind=20) + record(b"\x00" * 40)

    assert HandshakeAssembler().feed(KEY, 1, payload) == server_hello()


def test_shortest_server_hello_is_accepted():
    hello = message(2, b"\x03\x01" + b"r" * 32 + b"\x00\x00\x2f\x00")

    assert HandshakeAssembler().feed(KEY, 1, record(hello) + record(b"\x01", kind=20)) == hello


def test_message_instead_of_a_certificate_ends_the_wait():
    flight = server_hello() + message(14, b"")

    assert HandshakeAssembler().feed(KEY, 1, record(flight)) == flight


def test_starttls_after_plain_text():
    plain = [(at, b"EHLO a\r\n") for at in range(1, 100, 8)]

    assert feed_all(HandshakeAssembler(), [*plain, *split(record(CLIENT), 600, start=101)]) == [CLIENT]


def test_long_chain_still_gives_the_leaf():
    chain = server_hello() + certificate(leaf(), b"\x30" + b"x" * 30_000)
    stream = record(chain[:16_000]) + record(chain[16_000:])
    results = feed_all(HandshakeAssembler(), split(stream, 1460))

    assert len(results) == 1
    assert len(results[0]) <= MAX_STREAM_BYTES
    assert read_certificate(results[0]).subject_cn == "site.example"


@pytest.mark.parametrize("payload", [
    b"", record(b"a" * 50, kind=23), b"GET / HTTP/1.1\r\n\r\n", record(b"\x0b" + b"a" * 50),
    record(b"\x01\xff\xff\xff"),
    record(b"\x02" + b"\x00" * 39), record(b"\x01\x00\x00\x25" + b"\x03" * 37),
    b"\x16\x03\x01\xff\xff" + CLIENT[:100], b"\x16\x03\x01\xff\xff\x01aaaa",
    b"\x16\x03\x01\x00\x00\x01aaaa", b"\x16\x02\x01\x00\x05\x01aaaa",
])
def test_unrelated_payload_gives_nothing_and_is_not_kept_as_a_stream(payload: bytes):
    assembler = HandshakeAssembler()

    assert assembler.feed(KEY, 1, payload) is None
    assert not assembler._active


def test_oldest_connection_is_dropped_when_full():
    assembler = HandshakeAssembler(max_connections=2)
    first, second = split(record(CLIENT), 1000)
    for key in "abc":
        assembler.feed(key, *first)

    assert len(assembler._active) == 2
    assert [assembler.feed(key, *second) for key in "abc"] == [None, CLIENT, CLIENT]


def test_unrelated_connections_do_not_push_out_a_handshake():
    assembler = HandshakeAssembler()
    first, second = split(record(CLIENT), 1000)
    assembler.feed(KEY, *first)
    for number in range(6000):
        assembler.feed(number, 1, b"veri" * 100)

    assert len(assembler._waiting) <= 1024
    assert assembler.feed(KEY, *second) == CLIENT


def test_memory_per_direction_is_bounded():
    assembler = HandshakeAssembler()
    assembler.feed("bosluklu", 0, record(CLIENT)[:100])
    for number in range(400):
        assembler.feed("bosluklu", 200 + number, b"x" * 9000)
        assembler.feed("uzak", 200_000 + number * 70_000, b"x" * 60_000)
        assert held_bytes(assembler) <= 4 * MAX_STREAM_BYTES
    assembler = HandshakeAssembler()
    assembler.feed("kucuk", 0, record(CLIENT)[:100])
    for number in range(400):
        assembler.feed("kucuk", 200 + 2 * number, b"x")
    assert len(assembler._active["kucuk"].segments.pending) == 64


def test_finished_table_is_bounded(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(streams, "_MAX_FINISHED", 10)
    assembler = HandshakeAssembler()
    for number in range(50):
        assembler.feed(number, 1, record(CLIENT))

    assert len(assembler._finished) == 10


def test_stream_that_never_completes_is_released():
    assembler = HandshakeAssembler()
    results = feed_all(assembler, split(record(message(1, b"\x00" * 16_379))[:-1] + b"\x00" * 9000, 1460))

    assert results == []
    assert held_bytes(assembler) == 0


def test_random_input_never_raises():
    generator = random.Random(4)
    assembler = HandshakeAssembler(max_connections=5)
    data = record(CLIENT) + SERVER_STREAM
    for _ in range(20_000):
        start = generator.randrange(len(data))
        piece = bytearray(data[start:start + generator.randrange(400)])
        if piece and generator.random() < 0.3:
            piece[generator.randrange(len(piece))] = generator.randrange(256)
        assembler.feed(generator.randrange(8), generator.choice((start, generator.randrange(2**32))), bytes(piece))
        assert len(assembler._active) <= 5


def test_one_byte_records_stay_linear():
    """Her pakette baştan okumak, bir baytlık kayıtlarda karesel süreye çıkardı."""
    stream = b"".join(record(bytes([byte])) for byte in message(1, b"\x00" * 2600))
    started = time.perf_counter()
    feed_all(HandshakeAssembler(), split(stream, 1))

    assert time.perf_counter() - started < 0.5
