# modules/app_layer/smb.py
"""
Automated PCAP Forensic Analysis Tool - SMB komutları (TCP 445 ve 139).

Çerçevesi verilen baytların başında başlayan mesajlar okunur; bölünmüş mesajı
`message_streams` birleştirir. Şifreli (SMB3) ve sıkıştırılmış mesajların içeriği
okunamaz, None döner.
"""
import struct
from collections.abc import Iterator
from dataclasses import dataclass

from modules.app_layer.dns_header import escape_text

_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")
_U64 = struct.Struct("<Q")

_FRAME_HEADER = 4  # NetBIOS oturum başlığı: tür (0) ve 3 bayt uzunluk
_SMB1_MAGIC, _SMB2_MAGIC = b"\xffSMB", b"\xfeSMB"
_SMB1_HEADER, _SMB2_HEADER = 32, 64

# Girdi saldırganındır: binlerce küçük mesaj tek pakete sığdırılabilir.
_MAX_FRAMES = 64
_MAX_COMMANDS = 32
_MAX_ANDX = 4  # gerçek zincirler 1-2 halka
_MAX_DIALECTS = 16
_MAX_DIALECT_LENGTH = 32
_MAX_PATH_LENGTH = 512
# Yol taşıyan istekler birkaç yüz bayttır; bundan uzun çerçeve beklenmez.
_MAX_AWAITED = 8192

# Parolanın ya da hesabın reddi: LOGON_FAILURE, WRONG_PASSWORD, NO_SUCH_USER, ACCOUNT_LOCKED_OUT,
# ACCOUNT_DISABLED, PASSWORD_EXPIRED; sonuncusu SMB1'in eski DOS biçimi (ERRSRV, ERRbadpw).
_REFUSED_LOGINS = frozenset({0xC000006D, 0xC000006A, 0xC0000064, 0xC0000234, 0xC0000072, 0xC0000071, 0x00020002})
_NOT_FINISHED = frozenset({0xC0000016})  # "devam et": oturum açmanın olağan ilk yanıtı
_FIRST_ERROR = 0xC0000000

# FILE_WRITE_DATA, FILE_APPEND_DATA, GENERIC_ALL, GENERIC_WRITE. MAXIMUM_ALLOWED bilerek
# yoktur: "ne izin varsa ver" yazma niyeti göstermez. Öznitelik yazma izni de sayılmaz.
_WRITE_ACCESS = 0x2 | 0x4 | 0x10000000 | 0x40000000
_DIRECTORY_FILE = 0x1

_SMB2_NAMES = {0: "NEGOTIATE", 1: "SESSION_SETUP", 3: "TREE_CONNECT", 5: "CREATE", 0x11: "SET_INFO"}
_RESPONSE_FLAG, _ASYNC_FLAG, _RELATED_FLAG = 0x1, 0x2, 0x4
_FILE_INFO = 1
_RENAME_CLASSES = frozenset({10, 65})  # FileRenameInformation ve ...InformationEx

_SMB1_NAMES = {
    0x06: "DELETE", 0x07: "RENAME", 0x25: "TRANSACTION", 0x2D: "OPEN", 0x2E: "READ", 0x2F: "WRITE",
    0x32: "TRANSACTION2", 0x72: "NEGOTIATE", 0x73: "SESSION_SETUP", 0x75: "TREE_CONNECT",
    0xA0: "NT_TRANSACT", 0xA2: "CREATE",
}
_ANDX_COMMANDS = frozenset({0x2D, 0x2E, 0x2F, 0x73, 0x75, 0xA2})
_NO_ANDX = 0xFF


@dataclass(frozen=True, slots=True)
class SmbCommand:
    """Tek bir SMB isteği ya da yanıtı.

    `path` paylaşım yolu (TREE_CONNECT), dosya adı (CREATE, DELETE) ya da YENİ addır
    (RENAME); ayraç `/` olarak yazılır. Yanıtlar yol taşımaz: istek ile aynı bağlantıda
    `message_id` üzerinden eşlenir. SMB1'de bu numara 16 bittir ve yeniden kullanılır.
    """

    version: int  # 1 ya da 2; SMB 3.x de 2 başlığını kullanır
    name: str
    is_response: bool
    status: int  # istekte 0
    failed: bool
    message_id: int
    tree_id: int
    path: str = ""
    writes: bool = False  # CREATE dosyanın içeriğini değiştirme izni istiyor
    disposition: int = -1  # 0 yerine koy, 1 var olanı aç, 2 oluştur, 3 aç/oluştur, 4 ve 5 üzerine yaz
    is_directory: bool = False
    dialects: tuple[str, ...] = ()  # NEGOTIATE isteğinde teklif edilenler
    dialect: str = ""  # NEGOTIATE yanıtında seçilen; hiçbiri seçilmediyse boş

    @property
    def refuses_login(self) -> bool:
        """Sunucu oturum açma denemesini parola ya da hesap yüzünden mi reddetti?"""
        return self.is_response and self.name == "SESSION_SETUP" and self.status in _REFUSED_LOGINS


@dataclass(frozen=True, slots=True)
class SmbMessage:
    """Bir paketteki SMB komutları; tek pakette birden çok komut olabilir."""

    commands: tuple[SmbCommand, ...]


def _u16(data: bytes, offset: int) -> int:
    return _U16.unpack_from(data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return _U32.unpack_from(data, offset)[0]


def _clean_path(raw: bytes, is_unicode: bool = True) -> str:
    """Yolu rapora güvenle yazılacak hale getirir.

    `escape_text` ters bölüyü kaçışlar ve her yolu okunmaz yapardı; Windows adlarında
    `/` bulunamadığı için ayraç kayıpsız değiştirilir. Uzun yolun BAŞI atılır: dosya
    adı ve uzantısı sondadır.
    """
    text = raw.decode("utf-16-le" if is_unicode else "latin-1", errors="replace").rstrip("\x00").replace("\\", "/")
    if len(text) > _MAX_PATH_LENGTH:
        text = "..." + text[-_MAX_PATH_LENGTH:]
    return escape_text(text.encode("utf-8", errors="replace"))


def _slice_path(data: bytes, start: int, length: int, end: int) -> str:
    """Belirtilen yerdeki UTF-16 ad; pakete sığmıyorsa boş (yarım ad yanlış uzantı gösterirdi)."""
    return _clean_path(data[start : start + length]) if length and start + length <= end else ""


# --- SMB 2 ve 3 ---------------------------------------------------------------


def _smb2_details(command: int, is_response: bool, data: bytes, start: int, end: int) -> dict | None:
    """Komuta özgü alanlar; komut kurallara gerekmiyorsa ya da gövde kesikse None."""
    body = start + _SMB2_HEADER
    size = end - body
    if command == 0:
        if is_response:
            return {"dialect": f"0x{_u16(data, body + 4):04x}"} if size >= 6 else {}
        if size < 36:
            return {}
        count = min(_u16(data, body + 2), _MAX_DIALECTS, (size - 36) // 2)
        return {"dialects": tuple(f"0x{_u16(data, body + 36 + i * 2):04x}" for i in range(count))}
    if is_response or command == 1:
        return {}
    if command == 3:
        if size < 8:
            return None
        return {"path": _slice_path(data, start + _u16(data, body + 4), _u16(data, body + 6), end)}
    if command == 5:
        if size < 56:
            return None
        return {
            "path": _slice_path(data, start + _u16(data, body + 44), _u16(data, body + 46), end),
            "writes": bool(_u32(data, body + 24) & _WRITE_ACCESS),
            "disposition": _u32(data, body + 36),
            "is_directory": bool(_u32(data, body + 40) & _DIRECTORY_FILE),
        }
    # SET_INFO: yalnız yeniden adlandırma. Öznitelik ve boyut değişikliği çok sıktır, kural kullanmaz.
    if size < 32 or data[body + 2] != _FILE_INFO or data[body + 3] not in _RENAME_CLASSES:
        return None
    info = start + _u16(data, body + 8)
    if info + 20 > end:
        return None
    return {"name": "RENAME", "path": _slice_path(data, info + 20, _u32(data, info + 16), end)}


def _iterate_smb2(data: bytes, start: int, end: int) -> Iterator[SmbCommand]:
    """Bileşik istekteki komutlar; her adım en az bir başlık boyu ilerler."""
    tree_id = 0
    while end - start >= _SMB2_HEADER and data[start : start + 4] == _SMB2_MAGIC:
        command, flags, following = _u16(data, start + 12), _u32(data, start + 16), _u32(data, start + 20)
        stop = min(start + following, end) if following else end
        is_response = bool(flags & _RESPONSE_FLAG)
        if flags & _ASYNC_FLAG:
            tree_id = 0  # aynı baytlar eşzamansız işlem numarasıdır
        elif not flags & _RELATED_FLAG:  # ilişkili komut öncekinin paylaşımını kullanır
            tree_id = _u32(data, start + 36)
        if command in _SMB2_NAMES and stop - start >= _SMB2_HEADER:
            details = _smb2_details(command, is_response, data, start, stop)
            if details is not None:
                status = _u32(data, start + 8) if is_response else 0
                yield SmbCommand(**{
                    "version": 2, "name": _SMB2_NAMES[command], "is_response": is_response, "status": status,
                    "failed": status >= _FIRST_ERROR and status not in _NOT_FINISHED,
                    "message_id": _U64.unpack_from(data, start + 24)[0], "tree_id": tree_id,
                } | details)
        if following < _SMB2_HEADER:
            return
        start += following


# --- SMB 1 --------------------------------------------------------------------


def _terminated(data: bytes, base: int, offset: int, end: int, is_unicode: bool) -> tuple[str, int] | None:
    """Sıfırla biten ad ve bittiği konum; sonu pakette yoksa None.

    UTF-16 adlar mesaj başına göre çift konuma hizalanır.
    """
    if not is_unicode:
        stop = data.find(b"\x00", offset, end)
        return None if stop < 0 else (_clean_path(data[offset:stop], False), stop + 1)
    offset += (offset - base) % 2
    stop = data.find(b"\x00\x00", offset, end)
    # Çift olmayan konumdaki eşleşme bir harfin üst baytı ile sonrakinin alt baytıdır.
    while stop >= 0 and (stop - offset) % 2:
        stop = data.find(b"\x00\x00", stop + 1, end)
    return None if stop < 0 else (_clean_path(data[offset:stop]), stop + 2)


def _smb1_details(
    command: int, is_response: bool, is_unicode: bool, data: bytes, base: int, words: int, count: int, end: int
) -> dict:
    """Komuta özgü alanlar. `words` parametre alanının, `count` 16 bitlik parametre sayısının yeridir."""
    start = words + count * 2 + 2  # parametrelerden sonra 2 bayt uzunluk, sonra veri
    if command == 0x72:
        if is_response:
            chosen = count >= 1 and words + 2 <= end and _u16(data, words) != 0xFFFF
            return {"dialect": "SMB1"} if chosen else {}
        parts = data[start:end].split(b"\x00", _MAX_DIALECTS)[:_MAX_DIALECTS]
        return {"dialects": tuple(
            escape_text(part[1:][:_MAX_DIALECT_LENGTH]) for part in parts if part.startswith(b"\x02")
        )}
    if is_response or start > end:
        return {}
    if command == 0x75 and count >= 4:
        found = _terminated(data, base, start + _u16(data, words + 6), end, is_unicode)
        return {"path": found[0]} if found else {}
    if command == 0xA2 and count >= 24:
        name = start + ((start - base) % 2 if is_unicode else 0)
        length = _u16(data, words + 5)
        return {
            "path": _clean_path(data[name : name + length], is_unicode) if name + length <= end else "",
            "writes": bool(_u32(data, words + 15) & _WRITE_ACCESS),
            "disposition": _u32(data, words + 35),
            "is_directory": bool(_u32(data, words + 39) & _DIRECTORY_FILE),
        }
    if command in (0x06, 0x07):  # her adın önünde bir biçim baytı (4) vardır
        found = _terminated(data, base, start + 1, end, is_unicode)
        if found and command == 0x07:
            found = _terminated(data, base, found[1] + 1, end, is_unicode)
        return {"path": found[0]} if found else {}
    return {}


def _iterate_smb1(data: bytes, base: int, end: int) -> Iterator[SmbCommand]:
    """Mesajdaki komut ve ona zincirlenmiş (AndX) komutlar."""
    if end - base < _SMB1_HEADER:
        return
    command, flags, flags2 = data[base + 4], data[base + 9], _u16(data, base + 10)
    is_response = bool(flags & 0x80)
    status = _u32(data, base + 5) if is_response else 0
    # Eski DOS hata biçiminde sıfır dışındaki her değer hatadır.
    failed = (status >= _FIRST_ERROR and status not in _NOT_FINISHED) if flags2 & 0x4000 else status != 0
    offset = base + _SMB1_HEADER
    for _ in range(_MAX_ANDX):
        if offset >= end:
            return
        count, words = data[offset], offset + 1
        details: dict = {}
        if words + count * 2 <= end:
            details = _smb1_details(command, is_response, bool(flags2 & 0x8000), data, base, words, count, end)
        if failed:
            details.pop("dialect", None)
        yield SmbCommand(
            version=1, name=_SMB1_NAMES.get(command, f"0x{command:02x}"), is_response=is_response, status=status,
            failed=failed, message_id=_u16(data, base + 30), tree_id=_u16(data, base + 24), **details,
        )
        if command not in _ANDX_COMMANDS or count < 2 or words + 4 > end or data[words] == _NO_ANDX:
            return
        following = base + _u16(data, words + 2)
        if following <= offset:  # geriye işaret eden zincir döngü kurardı
            return
        command, offset = data[words], following


def read_smb(payload: bytes) -> SmbMessage | None:
    """TCP yükündeki SMB komutlarını okur; SMB değilse ya da okunacak komut yoksa None."""
    commands: list[SmbCommand] = []
    offset, total = 0, len(payload)
    for _ in range(_MAX_FRAMES):
        start = offset + _FRAME_HEADER
        if start + 4 > total or payload[offset] != 0:
            break
        offset = start + int.from_bytes(payload[offset + 1 : start])
        end = min(offset, total)
        magic = payload[start : start + 4]
        if magic == _SMB2_MAGIC:
            found = _iterate_smb2(payload, start, end)
        elif magic == _SMB1_MAGIC:
            found = _iterate_smb1(payload, start, end)
        else:
            break
        for command in found:
            commands.append(command)
            if len(commands) >= _MAX_COMMANDS:
                return SmbMessage(tuple(commands))
    return SmbMessage(tuple(commands)) if commands else None


def starts_smb(payload: bytes) -> bool:
    """Yük okunabilir bir SMB çerçevesinin başı olabilir mi? Bazı istemciler 4 baytlık öneki ayrı gönderir."""
    if payload[0] != 0:
        return False
    magic = bytes(payload[_FRAME_HEADER : _FRAME_HEADER + 4])
    return _SMB1_MAGIC.startswith(magic) or _SMB2_MAGIC.startswith(magic)


def measure_smb(payload: bytes) -> tuple[int, int | None]:
    """(son çerçevenin eksik baytı, bütün çerçevelerin toplam uzunluğu).

    Uzun çerçeve dosya verisidir (READ, WRITE); beklenmez, yalnız nerede bittiği söylenir.
    """
    offset, total = 0, len(payload)
    while offset < total:
        if total - offset < _FRAME_HEADER:
            return _FRAME_HEADER - (total - offset), None
        end = offset + _FRAME_HEADER + int.from_bytes(payload[offset + 1 : offset + _FRAME_HEADER])
        if end > total:
            return (0 if end - offset > _MAX_AWAITED else end - total), end
        offset = end
    return 0, offset
