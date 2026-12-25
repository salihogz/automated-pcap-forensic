# modules/app_layer/mail_login.py
"""
Automated PCAP Forensic Analysis Tool - IMAP oturum açma komutu ve ret yanıtı (TCP 143).

Posta istemcileri gün boyu bağlanıp parola gönderir; denemeyi ele veren sunucunun REDDİDİR.
Kullanıcı adı ve parola SAKLANMAZ.
"""
import re
from dataclasses import dataclass

IMAP_PORT = 143

# Etiketi istemci seçer; yanıt aynı etiketi taşır (RFC 9051 2.2.1).
_LOGIN = re.compile(rb"^([^\s(){%*\"\\]{1,64}) (?:LOGIN|AUTHENTICATE) ", re.IGNORECASE | re.MULTILINE)
# Sunucuya yüklenen e-postada da "please login to your account" satırı bulunabilir. Parola ancak
# paket bir IMAP komutuyla başlıyorsa ve LOGIN tam iki değer alıyorsa gönderilmiş sayılır.
_COMMAND = re.compile(
    rb"[^\s(){%*\"\\]{1,64} (?:LOGIN|AUTHENTICATE|CAPABILITY|NOOP|ID|ENABLE|LOGOUT|STARTTLS)\b", re.IGNORECASE
)
_VALUE = rb"(?:\"(?:[^\"\\\r\n]|\\.)*+\"|[^\s\"{][^\s]*+)"
_INLINE = re.compile(
    rb"^[^\s(){%*\"\\]{1,64} (?:LOGIN +" + _VALUE + rb" +(?:" + _VALUE + rb"[ \t]*\r?$|\{\d+\+\})"
    rb"|LOGIN +\{\d+\+\}|AUTHENTICATE +PLAIN +[^\s=])", re.IGNORECASE | re.MULTILINE
)
# `{5}` yazan istemci değeri ancak sunucu izin verince gönderir; `{5+}` beklemez.
_ASKING = re.compile(
    rb"^[^\s(){%*\"\\]{1,64} (?:AUTHENTICATE +(?:PLAIN|LOGIN)\b|LOGIN +(?:\S+ +)?\{\d+\}\r?$)",
    re.IGNORECASE | re.MULTILINE,
)
_REFUSAL = re.compile(rb"^([^\s(){%*\"\\]{1,64}) NO\b([^\r\n]{0,64})", re.IGNORECASE | re.MULTILINE)
_REFUSED_LOGIN = b"[AUTHENTICATIONFAILED]"  # RFC 5530
_MAX_BYTES = 8192


@dataclass(frozen=True, slots=True)
class ImapLogin:
    """İstemcinin oturum açma komutları."""

    tags: tuple[bytes, ...]
    # Parola bu pakette şifresiz gidiyor / sunucu isteyince gidecek. İkisi de False ise yöntem
    # parolayı açık etmez (CRAM-MD5, GSSAPI).
    sends_password: bool = False
    awaits_continue: bool = False


@dataclass(frozen=True, slots=True)
class ImapRefusal:
    """Sunucunun NO yanıtları: (etiket, parolayı reddettiğini açıkça söylüyor mu).

    NO, bulunmayan klasör gibi başka komutlara da verilir; açıkça söylemeyen yanıt
    ancak etiketi bir oturum açma komutununkiyse parola reddidir.
    """

    answers: tuple[tuple[bytes, bool], ...]


def read_imap(payload: bytes, from_server: bool) -> ImapLogin | ImapRefusal | None:
    """TCP yükündeki oturum açma komutları ya da NO yanıtları; ikisi de yoksa None."""
    data = payload[:_MAX_BYTES]
    if not from_server:
        tags = tuple(_LOGIN.findall(data))
        if not tags:
            return None
        is_command = _COMMAND.match(data) is not None
        is_inline = is_command and _INLINE.search(data) is not None
        return ImapLogin(tags, is_inline, is_command and not is_inline and _ASKING.search(data) is not None)
    answers = tuple((tag, _REFUSED_LOGIN in text.upper()) for tag, text in _REFUSAL.findall(data))
    return ImapRefusal(answers) if answers else None
