# modules/app_layer/ftp.py
"""
Automated PCAP Forensic Analysis Tool - FTP ve POP3 parola komutu.

Tek bağlantı içinde yüzlerce parola denenebilir; bağlantı sayan kural bunu görmez.
Parolanın kendisi SAKLANMAZ, yalnız denendiği bilinir.
"""
from dataclasses import dataclass

LOGIN_PORTS = frozenset({21, 110})


@dataclass(frozen=True, slots=True)
class LoginCommand:
    """İstemcinin parola gönderdiği komut."""

    command: str = "PASS"


def read_login_command(payload: bytes) -> LoginCommand | None:
    """Yük `PASS <parola>` satırıyla başlıyorsa komut, değilse None."""
    return LoginCommand() if payload[:5].upper() == b"PASS " else None
