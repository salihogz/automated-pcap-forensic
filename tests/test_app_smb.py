# tests/test_app_smb.py
"""SMB 1 ve 2/3 komut okuyucusu."""
import random
import struct

import pytest

from modules.app_layer.smb import SmbMessage, read_smb


def _frame(message: bytes) -> bytes:
    return b"\x00" + len(message).to_bytes(3) + message


def _smb2(command: int, body: bytes = b"", *, flags: int = 0, status: int = 0, following: int = 0,
          message_id: int = 7, tree_id: int = 5) -> bytes:
    return (
        b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, status, command, 1, flags, following, message_id, 0, tree_id, 9)
        + b"\x00" * 16 + body
    )


def _tree_connect(path: str) -> bytes:
    raw = path.encode("utf-16-le")
    return struct.pack("<HHHH", 9, 0, 64 + 8, len(raw)) + raw


def _create(path: str, access: int = 0x2, disposition: int = 2, options: int = 0) -> bytes:
    raw = path.encode("utf-16-le")
    return struct.pack(
        "<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, access, 0, 7, disposition, options, 64 + 56, len(raw), 0, 0
    ) + raw


def _rename(path: str, info_class: int = 10) -> bytes:
    raw = path.encode("utf-16-le")
    info = b"\x00" * 16 + struct.pack("<I", len(raw)) + raw
    return struct.pack("<HBBIHHI", 33, 1, info_class, len(info), 64 + 32, 0, 0) + b"F" * 16 + info


def _smb1(command: int, words: bytes = b"", data: bytes = b"", *, flags: int = 0, flags2: int = 0xC000,
          status: int = 0) -> bytes:
    header = b"\xffSMB" + struct.pack("<BIBHHQHHHHH", command, status, flags, flags2, 0, 0, 0, 5, 1, 2, 7)
    return header + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data


def _only(payload: bytes):
    [command] = read_smb(payload).commands
    return command


def test_smb2_negotiate_offer_and_choice():
    offer = struct.pack("<HHHHI", 36, 2, 1, 0, 0) + b"G" * 16 + b"\x00" * 8 + struct.pack("<HH", 0x0202, 0x0311)

    assert _only(_frame(_smb2(0, offer))).dialects == ("0x0202", "0x0311")
    answer = _only(_frame(_smb2(0, struct.pack("<HHH", 65, 1, 0x0311), flags=1)))
    assert (answer.is_response, answer.dialect) == (True, "0x0311")


def test_smb2_tree_connect():
    command = _only(_frame(_smb2(3, _tree_connect("\\\\SRV\\ADMIN$"))))

    assert (command.name, command.path, command.message_id, command.tree_id) == ("TREE_CONNECT", "//SRV/ADMIN$", 7, 5)


@pytest.mark.parametrize(("access", "writes"), [
    (0x2, True), (0x4, True), (0x40000000, True), (0x10000000, True),
    (0x1, False), (0x100, False), (0x02000000, False),  # okuma, öznitelik yazma, MAXIMUM_ALLOWED
])
def test_smb2_create(access: int, writes: bool):
    command = _only(_frame(_smb2(5, _create("a\\rapor.docx", access, 5, 0x40))))

    assert (command.path, command.writes, command.disposition, command.is_directory) == (
        "a/rapor.docx", writes, 5, False,
    )


def test_smb2_directory():
    assert _only(_frame(_smb2(5, _create("yeni", options=1)))).is_directory


@pytest.mark.parametrize("info_class", [10, 65])
def test_smb2_rename_carries_the_new_name(info_class: int):
    command = _only(_frame(_smb2(0x11, _rename("a\\rapor.docx.kilit", info_class))))

    assert (command.name, command.path) == ("RENAME", "a/rapor.docx.kilit")


def test_other_set_info_and_bulk_commands_are_not_kept():
    """READ/WRITE akışı her pakete bir nesne ekleseydi bellek dosya boyuyla büyürdü."""
    assert read_smb(_frame(_smb2(0x11, _rename("x", 4)))) is None
    assert read_smb(_frame(_smb2(9, b"\x00" * 100))) is None


def test_compound_request_inherits_the_tree():
    first = _smb2(5, _create("a.txt").ljust(72, b"\x00"), following=136)
    assert len(first) == 136
    second = _smb2(0x11, _rename("b.txt"), flags=4, tree_id=0xFFFFFFFF, message_id=8)

    commands = read_smb(_frame(first + second)).commands

    assert [(c.name, c.path, c.tree_id, c.message_id) for c in commands] == [
        ("CREATE", "a.txt", 5, 7), ("RENAME", "b.txt", 5, 8),
    ]


def test_two_frames_in_one_segment():
    payload = _frame(_smb2(3, _tree_connect("\\\\S\\IPC$"))) + _frame(_smb2(5, _create("svcctl")))

    assert [c.path for c in read_smb(payload).commands] == ["//S/IPC$", "svcctl"]


@pytest.mark.parametrize(("status", "failed"), [(0, False), (0x103, False), (0xC0000022, True), (0xC0000016, False)])
def test_smb2_status(status: int, failed: bool):
    command = _only(_frame(_smb2(5, b"\x00" * 88, flags=1, status=status)))

    assert (command.status, command.failed) == (status, failed)


def test_smb1_negotiate_offer():
    data = b"\x02NT LM 0.12\x00\x02SMB 2.002\x00"

    command = _only(_frame(_smb1(0x72, data=data)))

    assert (command.version, command.dialects) == (1, ("NT LM 0.12", "SMB 2.002"))


@pytest.mark.parametrize(("index", "status", "dialect"), [(0, 0, "SMB1"), (0xFFFF, 0, ""), (0, 0xC00000BB, "")])
def test_smb1_negotiate_choice(index: int, status: int, dialect: str):
    words = struct.pack("<H", index) + b"\x00" * 32

    assert _only(_frame(_smb1(0x72, words, flags=0x80, status=status))).dialect == dialect


def test_smb1_andx_chain():
    """Oturum açma ile paylaşıma bağlanma çoğu istemcide tek mesajdadır."""
    path = "\\\\S\\C$".encode("utf-16-le") + b"\x00\x00"
    session = _smb1(0x73, b"\x75\x00" + struct.pack("<H", 64) + b"\x00" * 20)
    session = session.ljust(64, b"\x00")
    # Parametreler 65'te, veri 75'te başlar: 1 bayt parola adı çift konuma getirir.
    words = b"\xff\x00\x00\x00\x00\x00" + struct.pack("<H", 1)
    tree = b"\x04" + words + struct.pack("<H", 1 + len(path)) + b"\x00" + path

    commands = read_smb(_frame(session + tree)).commands

    assert [(c.name, c.path) for c in commands] == [("SESSION_SETUP", ""), ("TREE_CONNECT", "//S/C$")]


def test_smb1_create():
    name = "\\svcctl".encode("utf-16-le")
    words = (
        b"\xff\x00\x00\x00\x00" + struct.pack("<H", len(name)) + b"\x00" * 8 + struct.pack("<I", 0x2)
        + b"\x00" * 16 + struct.pack("<II", 1, 0) + b"\x00" * 5
    )
    assert len(words) == 48

    # 32 + 1 + 48 + 2 = 83: tek konum, bir bayt dolgu gerekir.
    command = _only(_frame(_smb1(0xA2, words, b"\x00" + name)))

    assert (command.name, command.path, command.writes, command.disposition) == ("CREATE", "/svcctl", True, 1)


def test_smb1_rename():
    old, new = ("a.doc".encode("utf-16-le") + b"\x00\x00", "a.kilit".encode("utf-16-le") + b"\x00\x00")

    command = _only(_frame(_smb1(0x07, b"\x00\x00", b"\x04" + old + b"\x04\x00" + new)))

    assert (command.name, command.path) == ("RENAME", "a.kilit")


@pytest.mark.parametrize("magic", [b"\xfdSMB", b"\xfcSMB", b"GET "])
def test_encrypted_compressed_and_foreign_payload(magic: bytes):
    assert read_smb(_frame(magic + b"\x00" * 100)) is None


def test_name_is_escaped_and_long_path_keeps_the_extension():
    assert "\x1b" not in _only(_frame(_smb2(5, _create("a\x1b[31m.txt")))).path
    path = _only(_frame(_smb2(5, _create("d\\" * 400 + "x.kilit")))).path
    assert path.startswith("...")
    assert path.endswith("/x.kilit")
    assert len(path) <= 515


def test_name_cut_by_the_segment_is_not_reported():
    assert _only(_frame(_smb2(5, _create("rapor.docx.kilit")))[:-6]).path == ""


def test_every_truncation_is_safe():
    for message in (_smb2(5, _create("a")), _smb2(0x11, _rename("a")), _smb2(3, _tree_connect("a")),
                    _smb1(0x72, data=b"\x02NT LM 0.12\x00"), _smb1(0x07, b"\x00\x00", b"\x04a\x00\x00\x00")):
        payload = _frame(message)
        for size in range(len(payload)):
            assert isinstance(read_smb(payload[:size]), SmbMessage | None)


def test_random_input_never_raises():
    rng = random.Random(1)
    for _ in range(20_000):
        magic = rng.choice((b"\xfeSMB", b"\xffSMB"))
        payload = bytearray(_frame(magic + rng.randbytes(rng.randrange(200))))
        if magic == b"\xfeSMB" and len(payload) > 18:
            payload[16:18] = rng.choice((0, 1, 3, 5, 0x11)).to_bytes(2, "little")
        read_smb(bytes(payload))


def test_command_count_is_bounded():
    assert len(read_smb(_frame(_smb1(0x72)) * 1000).commands) <= 32


def test_backward_andx_stops():
    words = b"\x73\x00" + struct.pack("<H", 32) + b"\x00" * 22

    assert len(read_smb(_frame(_smb1(0x73, words))).commands) == 1
