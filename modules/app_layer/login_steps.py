# modules/app_layer/login_steps.py
"""
Automated PCAP Forensic Analysis Tool - SMTP/POP3 AUTH ve Telnet oturum açma adımları.

Parola bu protokollerde tek pakette durmaz: istemci başlar, sunucu ister, istemci yazar.
Burada yalnız paketin hangi adım olduğu söylenir; kullanıcı adı ve parola SAKLANMAZ.
"""
import re
from enum import Enum

SMTP_PORTS = frozenset({25, 587, 2525})
TELNET_PORTS = frozenset({23, 2323})
_POP3_PORT = 110
_IMAP_PORT = 143

_MAX_LINE = 512
# Yalnız parolayı olduğu gibi taşıyan yöntemler: CRAM-MD5, NTLM ve GSSAPI parolayı açık etmez.
_AUTH = re.compile(rb"AUTH[ \t]+(?:PLAIN|LOGIN)(?:[ \t]+([^\s=*][^\s]*))?[ \t]*\r?\n?\Z", re.IGNORECASE)
_PASSWORD_PROMPT = re.compile(
    rb"(?:passwor[dt]|passwd|passphrase|parola|(?:s|\xc5\x9f|\xc5\x9e|\xfe|\xde)ifre)[^\r\n:]{0,40}:[\s\0]*(?:\xff[\xfb-\xfe][\x00-\xff])*\Z",
    re.IGNORECASE,
)
_NAME_PROMPT = re.compile(
    rb"(?:login|username|user name|user)[ \t]*:[\s\0]*(?:\xff[\xfb-\xfe][\x00-\xff])*\Z", re.IGNORECASE
)
_TELNET_COMMAND = 0xFF  # IAC: seçenek pazarlığı, kullanıcının yazdığı değil


class LoginStep(Enum):
    """Bir paketin oturum açmadaki yeri. Üyeler tek nesnedir; Telnet'in her tuşu bellek tutmaz."""

    AUTH_STARTED = "auth_started"  # parola henüz gönderilmedi, sunucunun istemesi bekleniyor
    PASSWORD_SENT = "password_sent"
    CANCELLED = "cancelled"  # istemci `*` ile vazgeçti; parola gönderilmedi
    CONTINUE = "continue"  # sunucu devamını istiyor
    PASSWORD_ASKED = "password_asked"
    NAME_ASKED = "name_asked"
    TYPED = "typed"
    REFUSED = "refused"  # sunucu parolayı reddetti


def read_auth_command(payload: bytes) -> LoginStep | None:
    """İstemcinin `AUTH PLAIN|LOGIN` komutu; parola komutla birlikte de gelebilir."""
    if payload in (b"*\r\n", b"*\n"):
        return LoginStep.CANCELLED
    if payload[:4].upper() != b"AUTH" or (match := _AUTH.match(payload[:_MAX_LINE])) is None:
        return None
    # AUTH LOGIN'in yanındaki değer kullanıcı adıdır; parola yine sunucunun sorusundan sonra gelir.
    is_plain = payload[4:].lstrip()[:5].upper() == b"PLAIN"
    return LoginStep.PASSWORD_SENT if match.group(1) and is_plain else LoginStep.AUTH_STARTED


def read_continue(payload: bytes) -> LoginStep | None:
    """Sunucunun "devam et" yanıtı: SMTP'de 334, POP3 ve IMAP'te `+`."""
    return LoginStep.CONTINUE if payload[:4] in (b"334 ", b"334\r") or payload[:2] in (b"+ ", b"+\r") else None


def read_telnet(payload: bytes, from_server: bool) -> LoginStep | None:
    """Sunucunun ad ya da parola sorusu; istemcide ise yazılan bir karakter."""
    if not from_server:
        is_typed = payload[0] != _TELNET_COMMAND and any(32 < byte < 127 or byte > 159 for byte in payload[:64])
        return LoginStep.TYPED if is_typed else None
    end = payload[-_MAX_LINE:]
    if _PASSWORD_PROMPT.search(end):
        return LoginStep.PASSWORD_ASKED
    return LoginStep.NAME_ASKED if _NAME_PROMPT.search(end) else None


def read_login_step(payload: bytes, src_port: int, dst_port: int) -> LoginStep | None:
    """SMTP, POP3, IMAP ve Telnet yükündeki adım; başka portta ya da başka içerikte None."""
    if dst_port in SMTP_PORTS or dst_port == _POP3_PORT:
        return read_auth_command(payload)
    if src_port in SMTP_PORTS and payload[:4] in (b"535 ", b"535-"):  # RFC 4954: kimlik bilgisi geçersiz
        return LoginStep.REFUSED
    if src_port in SMTP_PORTS or src_port in (_POP3_PORT, _IMAP_PORT):
        return read_continue(payload)
    if src_port in TELNET_PORTS:
        return read_telnet(payload, True)
    return read_telnet(payload, False) if dst_port in TELNET_PORTS else None
