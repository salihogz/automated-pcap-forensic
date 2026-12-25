# tests/test_app_kerberos.py
"""Kerberos KDC mesajı okuyucusu."""
import random

import pytest

from modules.app_layer.kerberos import KerberosMessage, read_kerberos

CIPHER = b"GIZLI-SIFRELI-ICERIK"


def _tlv(tag: int, content: bytes) -> bytes:
    size = len(content)
    if size < 0x80:
        return bytes([tag, size]) + content
    return bytes([tag, 0x82]) + size.to_bytes(2) + content


def _field(number: int, content: bytes) -> bytes:
    return _tlv(0xA0 | number, content)


def _int(value: int) -> bytes:
    return _tlv(2, value.to_bytes(value.bit_length() // 8 + 1, signed=True))


def _name(*parts: bytes) -> bytes:
    strings = b"".join(_tlv(0x1B, part) for part in parts)
    return _tlv(0x30, _field(0, _int(1)) + _field(1, _tlv(0x30, strings)))


def _encrypted(etype: int, cipher: bytes = CIPHER) -> bytes:
    return _tlv(0x30, _field(0, _int(etype)) + _field(1, _int(2)) + _field(2, _tlv(4, cipher)))


def _padata(*kinds: int, value: bytes = b"x") -> bytes:
    return _tlv(0x30, b"".join(_tlv(0x30, _field(1, _int(kind)) + _field(2, _tlv(4, value))) for kind in kinds))


def _request(number: int = 10, padata: bytes = b"", etypes=(18, 23), client=(b"ali",), service=(b"krbtgt", b"LAB")):
    body = (
        _field(0, _tlv(3, b"\x00\x40\x81\x00\x10")) + (_field(1, _name(*client)) if client else b"")
        + _field(2, _tlv(0x1B, b"LAB")) + _field(3, _name(*service)) + _field(5, _tlv(0x18, b"20370913024805Z"))
        + _field(7, _int(12345)) + _field(8, _tlv(0x30, b"".join(map(_int, etypes))))
    )
    content = _field(1, _int(5)) + _field(2, _int(number)) + (_field(3, padata) if padata else b"")
    return _tlv(0x60 | number, _tlv(0x30, content + _field(4, _tlv(0x30, body))))


def _reply(number: int = 13, ticket_etype: int = 23, reply_etype: int = 18, service=(b"MSSQLSvc", b"db.lab"),
           cipher: bytes = CIPHER) -> bytes:
    ticket = _tlv(0x61, _tlv(0x30, (
        _field(0, _int(5)) + _field(1, _tlv(0x1B, b"LAB")) + _field(2, _name(*service))
        + _field(3, _encrypted(ticket_etype, cipher))
    )))
    return _tlv(0x60 | number, _tlv(0x30, (
        _field(0, _int(5)) + _field(1, _int(number)) + _field(3, _tlv(0x1B, b"LAB")) + _field(4, _name(b"ali"))
        + _field(5, ticket) + _field(6, _encrypted(reply_etype))
    )))


def _error(code: int, client: bytes = b"") -> bytes:
    return _tlv(0x7E, _tlv(0x30, (
        _field(0, _int(5)) + _field(1, _int(30)) + _field(4, _tlv(0x18, b"20240101000000Z")) + _field(5, _int(1))
        + _field(6, _int(code)) + (_field(8, _name(client)) if client else b"")
        + _field(9, _tlv(0x1B, b"LAB")) + _field(10, _name(b"krbtgt", b"LAB"))
    )))


def _tcp(message: bytes) -> bytes:
    return len(message).to_bytes(4) + message


@pytest.mark.parametrize("wrap", [bytes, _tcp])
def test_as_request(wrap):
    assert read_kerberos(wrap(_request())) == KerberosMessage(
        "AS-REQ", None, "ali", "krbtgt/LAB", "LAB", (18, 23), None, None, False,
    )


@pytest.mark.parametrize(("kinds", "expected"), [
    ((2, 128), True), ((128, 2), True), ((16,), True), ((136,), True), ((128, 149), False),
])
def test_preauth(kinds: tuple[int, ...], expected: bool):
    assert read_kerberos(_request(padata=_padata(*kinds))).has_preauth is expected


def test_tgs_reply():
    assert read_kerberos(_tcp(_reply())) == KerberosMessage(
        "TGS-REP", None, "ali", "MSSQLSvc/db.lab", "LAB", (), 23, 18, None,
    )


def test_error_with_and_without_client_name():
    """Windows KDC hatada istemci adını çoğu kez yazmaz; kural adı istekten bulur."""
    assert read_kerberos(_error(24)) == KerberosMessage(
        "KRB-ERROR", 24, "", "krbtgt/LAB", "LAB", (), None, None, None,
    )
    assert read_kerberos(_error(6, b"veli")).client_name == "veli"


def test_reply_cut_inside_the_ticket_keeps_service_and_etype():
    """Büyük PAC taşıyan yanıt birkaç TCP parçasına bölünür; ilk parça kurala yeter."""
    message = read_kerberos(_tcp(_reply(cipher=b"c" * 4000))[:1460])

    assert (message.service_name, message.ticket_etype, message.reply_etype) == ("MSSQLSvc/db.lab", 23, None)


def test_cut_request_does_not_claim_missing_preauth():
    message = read_kerberos(_tcp(_request(12, _padata(1, value=b"t" * 3000)))[:1460])

    assert (message.message_type, message.service_name, message.has_preauth) == ("TGS-REQ", "", None)


def test_negative_etype():
    assert read_kerberos(_request(etypes=(23, -133))).requested_etypes == (23, -133)


def test_etype_and_name_counts_are_bounded():
    assert len(read_kerberos(_request(etypes=(18,) * 1000)).requested_etypes) == 16
    assert read_kerberos(_request(service=(b"a",) * 50)).service_name == ""


def test_secrets_are_never_kept_and_names_are_escaped():
    assert CIPHER.decode() not in repr(read_kerberos(_reply()))
    assert "\x1b" not in read_kerberos(_request(client=(b"a\x1b[31m",))).client_name


@pytest.mark.parametrize("message", [
    b"", b"\x00" * 60, b"GET / HTTP/1.1\r\n\r\n", b"\x6a\x80" + b"\x00" * 40,
    _request().replace(b"\xa1\x03\x02\x01\x05", b"\xa1\x03\x02\x01\x04", 1),  # sürüm 4
])
def test_foreign_messages(message: bytes):
    assert read_kerberos(message) is None


def test_truncated_and_random_input_never_raises():
    for message in (_request(padata=_padata(128, 2)), _reply(), _error(24, b"ali")):
        for size in range(len(message)):
            assert isinstance(read_kerberos(message[:size]), KerberosMessage | None)
        rng = random.Random(1)
        for _ in range(10_000):
            changed = bytearray(message)
            for _ in range(3):
                changed[rng.randrange(len(changed))] = rng.randrange(256)
            read_kerberos(bytes(changed))
