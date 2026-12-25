"""TLS okuyucusu: hello mesajları, sertifika alanları ve düşmanca girdiye dayanıklılık."""
import random
import time
from datetime import UTC, datetime

import pytest

from modules.app_layer.ja4 import build_ja4
from modules.app_layer.tls import (
    CertificateInfo,
    ClientHello,
    ServerHello,
    read_certificate,
    read_client_hello,
    read_server_hello,
)


def sized(data: bytes, width: int) -> bytes:
    return len(data).to_bytes(width) + data


def message(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + sized(body, 3)


def record(data: bytes, kind: int = 22) -> bytes:
    return bytes([kind]) + b"\x03\x01" + sized(data, 2)


def extension(kind: int, data: bytes) -> bytes:
    return kind.to_bytes(2) + sized(data, 2)


def server_name(name: bytes, kind: int = 0) -> bytes:
    return extension(0, sized(bytes([kind]) + sized(name, 2), 2))


def supported(*versions: int) -> bytes:
    return extension(43, sized(b"".join(version.to_bytes(2) for version in versions), 1))


def client_hello(*extensions: bytes, legacy: int = 0x0303, session: bytes = b"s" * 32) -> bytes:
    body = legacy.to_bytes(2) + b"r" * 32 + sized(session, 1) + sized(b"\x13\x01\x00\x2f", 2) + sized(b"\x00", 1)
    return message(1, body + (sized(b"".join(extensions), 2) if extensions else b""))


def server_hello(*extensions: bytes, legacy: int = 0x0303) -> bytes:
    body = legacy.to_bytes(2) + b"r" * 32 + sized(b"s" * 32, 1) + b"\x00\x2f" + b"\x00"
    return message(2, body + (sized(b"".join(extensions), 2) if extensions else b""))


def der(tag: int, *parts: bytes) -> bytes:
    content = b"".join(parts)
    if len(content) < 128:
        return bytes([tag, len(content)]) + content
    return bytes([tag, 0x82]) + sized(content, 2)


def name(*common_names: bytes, tag: int = 0x0C) -> bytes:
    parts = [der(0x31, der(0x30, der(6, b"\x55\x04\x0a"), der(0x0C, b"Kurum")))]
    parts += [der(0x31, der(0x30, der(6, b"\x55\x04\x03"), der(tag, value))) for value in common_names]
    return der(0x30, *parts)


VALIDITY = der(0x30, der(0x17, b"240102030405Z"), der(0x18, b"20510203040506Z"))


def leaf(
    subject: bytes = name(b"site.example"), issuer: bytes = name(b"Yayinci"), validity: bytes = VALIDITY,
    version: bytes = der(0xA0, der(2, b"\x02")),
) -> bytes:
    body = der(
        0x30, version, der(2, b"\x07"), der(0x30, der(6, b"\x2a")), issuer, validity, subject, der(0x30, b"\x00" * 200)
    )
    return der(0x30, body, der(0x30, der(6, b"\x2a")), der(3, b"\x00" * 40))


def certificate(*chain: bytes) -> bytes:
    return message(11, sized(b"".join(sized(item, 3) for item in chain), 3))


def epoch(*parts: int) -> int:
    return int(datetime(*parts, tzinfo=UTC).timestamp())


def test_client_hello_fields_from_message_and_record():
    hello = client_hello(extension(10, b"\x00\x00"), server_name(b"a.example"), supported(0x0A0A, 0x0304, 0x0303))
    expected = ClientHello("a.example", "TLS 1.3", True, build_ja4(0x0304, [0x1301, 0x2F], [10, 0, 43], [], b""))

    assert read_client_hello(hello) == expected
    assert read_client_hello(record(hello)) == expected
    assert read_client_hello(record(hello[:50]) + record(hello[50:])) == expected


@pytest.mark.parametrize(("legacy", "expected"), [
    (0x0300, "SSL 3.0"), (0x0301, "TLS 1.0"), (0x0302, "TLS 1.1"), (0x0303, "TLS 1.2"),
])
def test_version_without_extensions(legacy: int, expected: str):
    hello = read_client_hello(client_hello(legacy=legacy, session=b""))
    assert (hello.sni, hello.version, hello.offers_tls13) == (None, expected, False)
    assert read_server_hello(server_hello(legacy=legacy)) == ServerHello(expected)


def test_highest_offered_version_wins_and_grease_does_not():
    assert read_client_hello(client_hello(supported(0xFAFA, 0x0301, 0x0303, 0x0302))).version == "TLS 1.2"
    assert read_client_hello(client_hello(supported(0xFAFA))).version == "TLS 1.2"
    assert read_client_hello(client_hello(supported(0x7F1C, 0x0303))).offers_tls13


def test_version_names_sort_from_old_to_new():
    names = [read_server_hello(server_hello(legacy=code)).negotiated_version for code in range(0x0300, 0x0305)]

    assert names == sorted(names)


def test_server_hello_uses_the_extension():
    assert read_server_hello(record(server_hello(extension(43, b"\x03\x04")))) == ServerHello("TLS 1.3")
    assert read_server_hello(server_hello(extension(43, b"\x03\x04\x00"))) == ServerHello("TLS 1.2")


@pytest.mark.parametrize(("raw", "expected"), [
    (b"a\x1b[2J.example", "a\\x1b[2J.example"), (b"\xff.example", "\\xff.example"), (b"a" * 400, "a" * 255),
    (b"", None),
])
def test_server_name_is_safe_text(raw: bytes, expected: str | None):
    assert read_client_hello(client_hello(server_name(raw))).sni == expected


def test_malformed_server_name_is_ignored():
    assert read_client_hello(client_hello(server_name(b"a.example", kind=1))).sni is None
    assert read_client_hello(client_hello(extension(0, b"\x00\x0c\x00\x00\x09a.exam"))).sni is None
    assert read_client_hello(client_hello(extension(0, b""), supported(0x0304))).version == "TLS 1.3"


@pytest.mark.parametrize("payload", [
    b"", b"\x16", b"\x01", b"\x16\x03\x01\x00\x05", b"GET / HTTP/1.1\r\n\r\n", record(b"\x01" * 50, kind=23),
    client_hello(legacy=0x0505), server_hello(legacy=0x0505), message(1, b"\x03\x03"), message(2, b"\x03\x03"),
])
def test_other_payloads_return_none(payload: bytes):
    assert read_client_hello(payload) is None
    assert read_server_hello(payload) is None


def test_hello_types_are_not_confused():
    assert read_client_hello(record(server_hello())) is None
    assert read_server_hello(record(client_hello())) is None


@pytest.mark.parametrize("wrap", [bytes, record])
def test_incomplete_hello_is_not_reported_as_missing_name(wrap):
    hello = wrap(client_hello(supported(0x0304), server_name(b"a.example")))
    for end in range(len(hello)):
        assert read_client_hello(hello[:end]) is None
    answer = wrap(server_hello(extension(43, b"\x03\x04")))
    for end in range(len(answer)):
        assert read_server_hello(answer[:end]) is None


def test_certificate_fields():
    expected = CertificateInfo(
        subject_cn="site.example", issuer_cn="Yayinci", self_signed=False,
        not_before=epoch(2024, 1, 2, 3, 4, 5), not_after=epoch(2051, 2, 3, 4, 5, 6),
    )
    flight = server_hello() + certificate(leaf(), leaf(subject=name(b"Ara")))

    assert read_certificate(leaf()) == expected
    assert read_certificate(certificate(leaf())) == expected
    assert read_certificate(flight) == expected
    assert read_certificate(record(flight[:90]) + record(flight[90:])) == expected
    assert read_certificate(leaf(version=b"")) == expected


def test_leaf_is_read_from_a_truncated_chain():
    flight = certificate(leaf(), leaf(subject=name(b"Ara")))

    assert read_certificate(flight[:-100]).subject_cn == "site.example"
    assert read_certificate(flight[:len(leaf()) + 9]) is None


def test_self_signed_compares_whole_names():
    same = name(b"kendim")

    assert read_certificate(leaf(subject=same, issuer=same)).self_signed
    other = der(0x30, der(0x31, der(0x30, der(6, b"\x55\x04\x03"), der(0x0C, b"kendim"))))
    assert not read_certificate(leaf(subject=same, issuer=other)).self_signed


@pytest.mark.parametrize(("tag", "raw", "expected"), [
    (0x0C, "şirket".encode(), "şirket"), (0x13, b"site", "site"), (0x14, b"caf\xe9", "café"),
    (0x1E, "şirket".encode("utf-16-be"), "şirket"), (0x1C, "ş".encode("utf-32-be"), "ş"),
    (0x0C, b"a\x1b[2J", "a\\x1b[2J"), (0x0C, b"\xff", "\\xff"), (0x0C, b"a" * 400, "a" * 255), (0x02, b"a", None),
])
def test_common_name_encodings(tag: int, raw: bytes, expected: str | None):
    assert read_certificate(leaf(subject=name(raw, tag=tag))).subject_cn == expected


def test_common_name_choice():
    assert read_certificate(leaf(subject=name(b"genel", b"ozel"))).subject_cn == "ozel"
    assert read_certificate(leaf(subject=name())).subject_cn is None
    assert read_certificate(leaf(subject=der(0x30))).subject_cn is None


@pytest.mark.parametrize(("tag", "raw", "expected"), [
    (0x17, b"491231235959Z", epoch(2049, 12, 31, 23, 59, 59)), (0x17, b"500101000000Z", epoch(1950, 1, 1)),
    (0x17, b"2401020304Z", epoch(2024, 1, 2, 3, 4)), (0x17, b"240102030405+0300", epoch(2024, 1, 2, 0, 4, 5)),
    (0x18, b"20240102030405-0130", epoch(2024, 1, 2, 4, 34, 5)),
    (0x18, b"20240102030405.25Z", epoch(2024, 1, 2, 3, 4, 5)),
    (0x17, b"241302030405Z", None), (0x17, b"240102030405", None), (0x18, b"99991231235959-2359", None),
    (0x18, b"00000101000000Z", None), (0x17, b"", None), (0x0C, b"240102030405Z", None),
])
def test_time_formats(tag: int, raw: bytes, expected: int | None):
    result = read_certificate(leaf(validity=der(0x30, der(tag, raw), der(0x17, b"300101000000Z"))))

    assert (result.not_before, result.not_after) == (expected, epoch(2030, 1, 1))


@pytest.mark.parametrize("data", [
    b"", b"\x30", b"\x30\x80\x00\x00", b"\x30\x84\xff\xff\xff\xff", b"\x30\x89" + b"\x01" * 20, b"\x3f\x01\x00",
    der(0x30, der(0x30)), der(0x31, leaf()[4:]), leaf(validity=der(0x30, der(0x17, b"240102030405Z"))),
    leaf(subject=der(0x31)), leaf(subject=b"\x30\x80"), certificate(), server_hello(),
    b"\x17\x03\x03\x00\x01a", b"\x0b\x00\x00",
])
def test_unreadable_certificate_is_none(data: bytes):
    assert read_certificate(data) is None


def test_every_truncation_and_corruption_is_safe():
    generator = random.Random(4)
    seeds = [
        record(client_hello(server_name(b"a.example"), supported(0x0304))),
        record(server_hello(extension(43, b"\x03\x04")) + certificate(leaf(), leaf())), leaf(),
    ]
    readers = (read_client_hello, read_server_hello, read_certificate)
    for seed in seeds:
        for end in range(len(seed) + 1):
            for reader in readers:
                reader(seed[:end])
    for _ in range(6000):
        data = bytearray(generator.choice(seeds))
        for _ in range(generator.randrange(1, 6)):
            data[generator.randrange(len(data))] = generator.randrange(256)
        noise = bytes([generator.choice((1, 2, 11, 22, 48))]) + generator.randbytes(generator.randrange(90))
        for reader in readers:
            reader(bytes(data))
            reader(noise)


@pytest.mark.parametrize("data", [
    b"\x16\x03\x01\x00\x00" * 200_000, b"\x02" + b"\x00" * 1_000_000, record(b"\x02\x00\x00\x00") * 100_000,
    message(1, b"\x03\x03" + b"r" * 32 + b"\x00\x00\x02ab\x01\x00" + sized(b"\x00" * 16_000, 2)),
    leaf(subject=der(0x30, b"\x31\x00" * 7000)), b"\x30\x84\x00\x0f\x42\x40" + b"\x30\x00" * 500_000,
])
def test_repetitive_input_is_bounded(data: bytes):
    started = time.perf_counter()
    for reader in (read_client_hello, read_server_hello, read_certificate):
        reader(data)

    assert time.perf_counter() - started < 0.3
