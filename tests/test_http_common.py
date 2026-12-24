# tests/test_http_common.py
"""HTTP kurallarının ortak yardımcıları: eşleştirme, dosya adı, imza."""
import pytest

from modules.app_layer.http import HttpMessage
from modules.models import PacketInfo
from modules.rules.http_common import (
    HttpExchange,
    executable_kind,
    file_extension,
    file_name,
    pair_exchanges,
    url_path,
)

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.10", "93.184.216.34"


def _packet(offset, app=None, *, reply=False, flags="PA", **overrides) -> PacketInfo:
    ends = (SERVER, CLIENT, 80, 40000) if reply else (CLIENT, SERVER, 40000, 80)
    fields = {
        "id": 1, "epoch_time": T0 + offset, "src_ip": ends[0], "dst_ip": ends[1], "is_ipv6": False,
        "network_protocol": "IPv4", "transport_protocol": "TCP", "application_protocol": "HTTP",
        "length": 500, "src_port": ends[2], "dst_port": ends[3], "tcp_flags": flags, "app": app,
    }
    return PacketInfo(**(fields | overrides))


def _ask(offset, target, **overrides) -> PacketInfo:
    return _packet(offset, HttpMessage(False, method="GET", target=target), **overrides)


def _answer(offset, status=200, length=None, **overrides) -> PacketInfo:
    return _packet(offset, HttpMessage(True, status=status, content_length=length), reply=True, **overrides)


def _pairs(packets) -> list[tuple[str | None, int | None]]:
    return [
        (item.request.target if item.request else None, item.response.status if item.response else None)
        for item in pair_exchanges(packets)
    ]


def test_keep_alive_requests_get_their_own_answers():
    packets = [_ask(0, "/a"), _answer(1, 200), _ask(2, "/b"), _answer(3, 404)]

    assert _pairs(packets) == [("/a", 200), ("/b", 404)]
    assert _pairs(packets[::-1]) == [("/a", 200), ("/b", 404)]


def test_ends_and_time_belong_to_the_client_and_the_request():
    [exchange] = pair_exchanges([_ask(0, "/a"), _answer(1)])

    assert (exchange.client_ip, exchange.client_port) == (CLIENT, 40000)
    assert (exchange.server_ip, exchange.server_port) == (SERVER, 80)
    assert exchange.epoch_time == T0


def test_ambiguous_connection_is_never_paired_again():
    packets = [_ask(0, "/a"), _ask(1, "/b"), _answer(2, 404), _ask(3, "/c"), _answer(4, 404)]

    assert _pairs(packets) == [("/a", None), ("/b", None), (None, 404), ("/c", None), (None, 404)]


def test_new_connection_on_the_same_ports_starts_clean():
    packets = [_ask(0, "/a"), _packet(1, flags="S", app=None), _ask(2, "/b"), _answer(3, 404)]

    assert _pairs(packets) == [("/a", None), ("/b", 404)]


def test_packets_captured_twice_do_not_break_pairing():
    packets = [_ask(0, "/a"), _ask(0, "/a"), _answer(1, 404), _answer(1, 404), _ask(2, "/b"), _answer(3, 200)]

    assert _pairs(packets) == [("/a", 404), (None, 404), ("/b", 200)]
    assert [item.repeated_response for item in pair_exchanges(packets)] == [False, True, False]


def test_interim_answer_is_skipped():
    assert _pairs([_ask(0, "/a"), _answer(1, 100), _answer(2, 401)]) == [("/a", 401)]


def test_capture_starting_with_an_answer():
    assert _pairs([_answer(0, 200), _ask(1, "/b"), _answer(2, 404)]) == [(None, 200), ("/b", 404)]


def test_packets_without_time_are_ignored():
    assert pair_exchanges([_ask(0, "/a", epoch_time=0.0)]) == []


@pytest.mark.parametrize(("target", "path"), [
    ("/a/b?user=x", "/a/b"), ("http://site.com/a?x", "/a"), ("http://site.com", "/"), ("/a;id=1", "/a"),
    (None, "/"), ("?x", "/"),
])
def test_url_path(target, path):
    assert url_path(target) == path


@pytest.mark.parametrize(("target", "disposition", "name"), [
    ("/x/setup.exe?v=1", None, "setup.exe"), ("/get.php", "C:\\tmp\\a.exe", "a.exe"),
    ("/x/a%2Eexe", None, "a.exe"), ("/x/", None, ""),
])
def test_file_name(target, disposition, name):
    exchange = HttpExchange(
        CLIENT, 1, SERVER, 80, T0, HttpMessage(False, target=target),
        HttpMessage(True, disposition_filename=disposition),
    )

    assert file_name(exchange) == name
    assert file_name(exchange, trust_request=False) == (name if disposition else "")


@pytest.mark.parametrize(("name", "extension"), [
    ("a.EXE", "exe"), ("photo.jpg.exe", "exe"), ("a.exe. ", "exe"), ("README", ""), (".htaccess", ""), ("", ""),
])
def test_file_extension(name, extension):
    assert file_extension(name) == extension


@pytest.mark.parametrize(("magic", "kind"), [
    (b"MZ\x90\x00\x03\x00\x00\x00", "Windows (MZ)"), (b"MZ is te", None), (b"MZ", None),
    (b"\x7fELF\x02\x01\x01\x00", "Linux (ELF)"), (b"\xcf\xfa\xed\xfe\x07\x00\x00\x01", "macOS (Mach-O)"),
    (b"\xca\xfe\xba\xbe\x00\x00\x00\x02", "macOS (Mach-O)"), (b"\xca\xfe\xba\xbe\x00\x00\x00\x34", None),
    (b"\x1f\x8b\x08\x00\x00\x00\x00\x00", None), (b"", None),
])
def test_executable_kind(magic, kind):
    assert executable_kind(magic) == kind
