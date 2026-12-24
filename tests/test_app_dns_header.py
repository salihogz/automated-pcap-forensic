"""DNS/LLMNR/mDNS okuyucusu: alanlar, bozuk girdi ve saldırgan denetimindeki metin."""
import random
import struct
import time
from socket import AF_INET, AF_INET6, inet_pton

import pytest

from modules.app_layer.dns_header import MAX_ADDRESSES, DnsHeader, escape_text, read_dns_header

POINTER = b"\xc0\x0c"  # ilk sorunun adı


def _name(text: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".") if p) + b"\x00"


def _question(name: bytes, kind: int = 1) -> bytes:
    return name + struct.pack("!HH", kind, 1)


def _record(owner: bytes, kind: int, data: bytes, ttl: int = 300, record_class: int = 1) -> bytes:
    return owner + struct.pack("!HHIH", kind, record_class, ttl, len(data)) + data


def _a(ip: str, ttl: int = 300, owner: bytes = POINTER, record_class: int = 1) -> bytes:
    if ":" in ip:
        return _record(owner, 28, inet_pton(AF_INET6, ip), ttl, record_class)
    return _record(owner, 1, inet_pton(AF_INET, ip), ttl, record_class)


def _message(flags: int, questions=(), answers=(), extras=(), transaction_id: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", transaction_id, flags, len(questions), len(answers), 0, len(extras))
    return header + b"".join((*questions, *answers, *extras))


QUESTION = _question(_name("WwW.Example.com"))
RESPONSE = _message(
    0x8180, [QUESTION],
    [_record(POINTER, 5, _name("cdn.example.net"), 60), _a("192.0.2.1", 30), _a("2001:db8::1", 45)],
)


def test_query_fields_keep_original_case():
    assert read_dns_header(_message(0x0100, [_question(_name("WwW.Example.com"), 28)])) == DnsHeader(
        0x1234, False, 0, "WwW.Example.com", 28, "", (), None,
    )


def test_response_fields():
    assert read_dns_header(RESPONSE) == DnsHeader(
        0x1234, True, 0, "WwW.Example.com", 1, "WwW.Example.com", ("192.0.2.1", "2001:db8::1"), 30,
    )


@pytest.mark.parametrize("rcode", [2, 3, 5, 15])
def test_response_code(rcode: int):
    parsed = read_dns_header(_message(0x8180 | rcode, [QUESTION]))

    assert parsed.rcode == rcode
    assert parsed.min_ttl is None


def test_min_ttl_ignores_additional_section_but_not_cname():
    message = _message(0x8180, [QUESTION], [_record(POINTER, 5, _name("a.b"), 7), _a("192.0.2.1", 90)],
                       [_a("192.0.2.9", 1)])

    parsed = read_dns_header(message)

    assert parsed.min_ttl == 7
    assert parsed.answer_ips == ("192.0.2.1",)


def test_mdns_response_has_no_question_but_names_the_answer():
    message = _message(0x8400, answers=[
        _record(_name("_smb._tcp.local"), 12, _name("x.local"), 4500),
        _a("192.0.2.7", 120, _name("printer.local"), record_class=0x8001),  # önbelleği temizle biti
    ], transaction_id=0)

    assert read_dns_header(message) == DnsHeader(0, True, 0, "", 0, "printer.local", ("192.0.2.7",), 120)


def test_known_answers_in_mdns_query_are_not_answers():
    parsed = read_dns_header(_message(0, [QUESTION], [_a("192.0.2.1")]))

    assert not parsed.is_response
    assert (parsed.answer_ips, parsed.answer_name, parsed.min_ttl) == ((), "", None)


def test_llmnr_answer_with_repeated_name():
    name = _name("WPAD")
    parsed = read_dns_header(_message(0x8000, [_question(name)], [_a("192.0.2.66", 30, name)]))

    assert (parsed.question_name, parsed.answer_name, parsed.answer_ips) == ("WPAD", "WPAD", ("192.0.2.66",))


def test_all_questions_are_skipped_before_answers():
    message = _message(0x8400, [QUESTION, _question(_name("other.example")), _question(POINTER)], [_a("192.0.2.1")])

    assert read_dns_header(message).answer_ips == ("192.0.2.1",)


def test_other_class_and_wrong_length_are_not_addresses():
    message = _message(0x8180, [QUESTION], [
        _a("192.0.2.1", record_class=3), _record(POINTER, 1, b"\x01\x02\x03"), _a("192.0.2.3"),
    ])

    assert read_dns_header(message).answer_ips == ("192.0.2.3",)


def test_address_count_is_limited_but_ttl_is_not():
    message = _message(0x8180, [QUESTION], [_a(f"192.0.2.{i}", 300 - i) for i in range(MAX_ADDRESSES + 5)])

    parsed = read_dns_header(message)

    assert parsed.answer_ips == tuple(f"192.0.2.{i}" for i in range(MAX_ADDRESSES))
    assert parsed.min_ttl == 300 - MAX_ADDRESSES - 4


def test_garbage_after_answer_does_not_hide_it():
    message = bytearray(_message(0x8180, [QUESTION], [_a("192.0.2.1"), b"\x80" * 11]))

    assert read_dns_header(bytes(message)).answer_ips == ("192.0.2.1",)


@pytest.mark.parametrize("name", [
    b"\xc0\x0c",                      # kendine işaret
    b"\x01a\xc0\x0c",                 # etiket ekleyerek dönen döngü
    b"\xc0\x40",                      # ileriye işaret
    b"\xc0\x00",                      # başlığa işaret
    b"\x40" + b"a" * 64 + b"\x00",    # 63'ten uzun etiket
    b"\x3f" * 256 + b"\x00",          # 255'ten uzun ad
])
def test_bad_question_name_is_rejected(name: bytes):
    assert read_dns_header(_message(0x0100, [_question(name) + bytes(80)])) is None


def test_longest_legal_name_is_read():
    name = (b"\x3f" + b"a" * 63) * 3 + b"\x3d" + b"a" * 61 + b"\x00"
    assert len(name) == 255
    assert len(read_dns_header(_message(0, [_question(name)])).question_name) == 253

    longer = (b"\x3f" + b"a" * 63) * 3 + b"\x3e" + b"a" * 62 + b"\x00"
    assert read_dns_header(_message(0, [_question(longer)])) is None


def test_pointer_chain_length_is_limited():
    """Etiket eklemeden zıplayan zinciri ad uzunluğu durduramaz."""
    def chain(jumps: int) -> bytes:
        first = _record(b"\x00", 16, b"\x01x\x00" + b"".join(
            struct.pack("!H", 0xC000 | (28 if i == 0 else 31 + 2 * (i - 1))) for i in range(jumps - 1)
        ))
        owner = struct.pack("!H", 0xC000 | (31 + 2 * (jumps - 2)))
        return _message(0x8180, [_question(b"\x00")], [first, _a("192.0.2.1", owner=owner)])

    assert read_dns_header(chain(10)).answer_name == "x"
    assert read_dns_header(chain(11)).answer_name == ""
    assert read_dns_header(chain(11)).answer_ips == ("192.0.2.1",)


@pytest.mark.parametrize("payload", [
    b"", b"\x00" * 11, b"\x00" * 60, b"\xff" * 60, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    b"\x80\x00" * 6, b"\x12\x34\x01\x00" + b"\x00" * 8, b"\x12\x34\x81\x80" + b"\x00" * 9,
])
def test_unrelated_payload(payload: bytes):
    assert read_dns_header(payload) is None


def test_counters_that_cannot_fit_are_not_dns():
    message = bytearray(_message(0x0100, [QUESTION]))
    message[6:8] = b"\x20\x20"

    assert read_dns_header(bytes(message)) is None


def test_header_only_error_response():
    assert read_dns_header(b"\x12\x34\x81\x81" + b"\x00" * 8) == DnsHeader(0x1234, True, 1, "", 0, "", (), None)


@pytest.mark.parametrize(("label", "expected"), [
    (b"a\x1b[31m", "a\\x1b[31m"),
    (b"a\r\nb", "a\\x0d\\x0ab"),
    (b"\\x1b", "\\x5cx1b"),                              # düz metin, gerçek ESC ile karışmaz
    (b"evil.com", "evil\\x2ecom"),                      # tek etiket, alan adı değil
    (b"\xff\xe4", "\\xff\\xe4"),
    ("yazıcı".encode(), "yazıcı"),
    ("a\u202eb".encode(), "a\\u202eb"),                 # yazı yönünü çeviren karakter
    ("a\U000e0041".encode(), "a\\U000e0041"),
])
def test_name_text_is_escaped(label: bytes, expected: str):
    message = _message(0, [_question(bytes([len(label)]) + label + b"\x03com\x00")])

    assert read_dns_header(message).question_name == f"{expected}.com"


def test_root_name_and_plain_text():
    assert read_dns_header(_message(0, [_question(b"\x00", 2)])).question_name == ""
    assert escape_text(b"abc def") == "abc def"


def test_every_truncation_is_safe_and_never_invents():
    whole = read_dns_header(RESPONSE)
    seen = set()
    for size in range(len(RESPONSE)):
        cut = read_dns_header(RESPONSE[:size])
        if cut is None:
            continue
        assert (cut.transaction_id, cut.question_name) == (whole.transaction_id, whole.question_name)
        assert cut.answer_ips == whole.answer_ips[: len(cut.answer_ips)]
        seen.add(cut.answer_ips)
    assert seen == {(), ("192.0.2.1",)}


def test_random_bytes_never_raise():
    rng = random.Random(5)
    for _ in range(20_000):
        noisy = bytearray(RESPONSE)
        for _ in range(rng.randint(1, 6)):
            noisy[rng.randrange(len(noisy))] = rng.randrange(256)
        read_dns_header(bytes(noisy))
        read_dns_header(rng.randbytes(rng.randint(0, 80)))
        read_dns_header(b"\x00\x00\x80\x00\x00\x01\x00\x03\x00\x00\x00\x00" + rng.randbytes(60))


def test_largest_hostile_message_is_cheap():
    """64 KB dolusu kayıt hep aynı uzun ada işaret etse de iş mesaj boyuyla sınırlıdır."""
    long_name = (b"\x01a" * 120) + b"\x00"
    records = [_record(POINTER, 1, b"\x01\x02\x03\x04")] * 4000
    message = _message(0x8180, [_question(long_name)], records)

    start = time.perf_counter()
    parsed = read_dns_header(message)

    assert len(parsed.answer_ips) == MAX_ADDRESSES
    assert time.perf_counter() - start < 0.5
