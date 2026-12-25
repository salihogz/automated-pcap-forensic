# modules/app_layer/ja4.py
"""
Automated PCAP Forensic Analysis Tool - JA4 istemci parmak izi.

Aynı TLS kütüphanesi ClientHello'yu hep aynı biçimde kurar; parmak izi, adresi ve adı
değişen bir programı tanımaya yarar. Bir kimlik DEĞİLDİR: aynı kütüphaneyi kullanan iki
program aynı izi verir, isteyen program başkasının izini taklit eder. Bu yüzden yalnız
bilgi olarak yazılır, hiçbir kural bununla suçlamaz.

Biçim: https://github.com/FoxIO-LLC/ja4 (JA4, BSD 3-Clause). Sayılar ve sıralama o
tanımdan gelir; "sadeleştirilen" iz başka araçların listeleriyle eşleşmez.
"""
import hashlib
from collections.abc import Sequence

_SERVER_NAME = 0
_ALPN = 16
_MAX_COUNT = 99
_EMPTY_HASH = "0" * 12
_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2"}


def is_grease(code: int) -> bool:
    """Sunucuları sınamak için araya atılan anlamsız değer (RFC 8701): 0x0a0a, 0x1a1a ... 0xfafa."""
    return code & 0x0F0F == 0x0A0A and code >> 8 == code & 0xFF


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text else _EMPTY_HASH


def _names(codes: Sequence[int]) -> str:
    return ",".join(f"{code:04x}" for code in codes)


def _alpn_code(protocol: bytes) -> str:
    """İlk uygulama protokolünün ilk ve son karakteri; harf ya da rakam değilse onaltılık yazımından."""
    if not protocol:
        return "00"
    text = protocol[:1] + protocol[-1:]
    if text.isalnum():
        return text.decode("ascii")
    digits = protocol.hex()
    return digits[0] + digits[-1]


def build_ja4(
    version: int, ciphers: Sequence[int], extensions: Sequence[int], signatures: Sequence[int], alpn: bytes
) -> str:
    """TCP üzerindeki bir ClientHello'nun JA4 değeri. `alpn` listedeki ilk protokoldür."""
    ciphers = sorted(code for code in ciphers if not is_grease(code))
    extensions = [code for code in extensions if not is_grease(code)]
    hashed = _names(sorted(code for code in extensions if code not in (_SERVER_NAME, _ALPN)))
    # İmza algoritmalarının sırası istemciye özgüdür, bu yüzden sıralanmaz.
    if signature_names := _names([code for code in signatures if not is_grease(code)]):
        hashed += f"_{signature_names}"
    return (
        f"t{_VERSIONS.get(version, '00')}{'d' if _SERVER_NAME in extensions else 'i'}"
        f"{min(len(ciphers), _MAX_COUNT):02}{min(len(extensions), _MAX_COUNT):02}{_alpn_code(alpn)}"
        f"_{_hash(_names(ciphers))}_{_hash(hashed)}"
    )
