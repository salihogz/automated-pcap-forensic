# modules/app_layer/ftp.py
"""
Automated PCAP Forensic Analysis Tool - FTP ve POP3 oturum açma komutları.

Tek bağlantı içinde yüzlerce parola denenebilir; bağlantı sayan kural bunu görmez.
Kullanıcı adı ve parola SAKLANMAZ: yalnız parolanın gönderildiği ve hesabın herkese
açık (anonymous) olup olmadığı bilinir.
"""
import re
from dataclasses import dataclass

LOGIN_PORTS = frozenset({21, 110, 2121})

_MAX_BYTES = 512
_COMMAND = re.compile(rb"^(USER|PASS) ([^\r\n]*)", re.IGNORECASE | re.MULTILINE)
# Bu hesapların parolası gizli değildir (RFC 1635).
_PUBLIC_ACCOUNTS = frozenset({b"anonymous", b"ftp"})


@dataclass(frozen=True, slots=True)
class LoginCommand:
    """İstemcinin ad (`USER`) ya da parola (`PASS`) gönderdiği komut."""

    command: str = "PASS"
    # Komutun ait olduğu hesap herkese açık mı; aynı pakette USER yoksa bilinmez (None).
    is_public: bool | None = None

    @property
    def sends_password(self) -> bool:
        return self.command == "PASS"


def read_login_command(payload: bytes) -> LoginCommand | None:
    """Yük `USER` ya da `PASS` satırıyla başlıyorsa komut, değilse None.

    İkisi tek pakette gelebilir; o zaman parola komutu esas alınır.
    """
    if payload[:5].upper() not in (b"USER ", b"PASS "):
        return None
    is_public = None
    accounts = []
    for command, value in _COMMAND.findall(payload[:_MAX_BYTES]):
        if command.upper() == b"PASS":
            accounts.append(is_public)
        else:
            is_public = value.strip().lower() in _PUBLIC_ACCOUNTS
    if not accounts:
        return LoginCommand("USER", is_public)
    # Tek pakette iki hesap denendiyse anonim olan ötekini gizlemesin.
    return LoginCommand("PASS", False if False in accounts else accounts[0])
