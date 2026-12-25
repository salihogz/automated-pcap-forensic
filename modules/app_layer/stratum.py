# modules/app_layer/stratum.py
"""
Automated PCAP Forensic Analysis Tool - Stratum (madencilik havuzu) mesajını tanıma.

Cüzdan adresi, kullanıcı ve parola aynı satırda durur; hiçbiri saklanmaz, yalnız
yöntem adı okunur.
"""
import re
from dataclasses import dataclass

# Yöntem adı satırın sonunda da olabilir; uzun iş tanımları boşuna taranmasın.
_MAX_SCAN = 1024
_METHOD = re.compile(rb'"method"\s{0,8}:\s{0,8}"([A-Za-z_.]{3,24})"')
_RESULT = re.compile(rb'"result"\s{0,8}:\s{0,8}[^\s]')
RESULT = "result"  # havuzun çağrıya yanıtı; yöntem adı taşımaz
_MINER_METHODS = frozenset({
    b"mining.subscribe", b"mining.authorize", b"mining.submit",
    b"eth_submitLogin", b"eth_getWork", b"eth_submitWork", b"eth_submitHashrate",
})
_POOL_METHODS = frozenset({b"mining.notify", b"mining.set_difficulty", b"mining.set_target"})


@dataclass(frozen=True, slots=True)
class StratumMessage:
    """Madenci ile havuz arasındaki JSON-RPC çağrısı."""

    method: str
    from_miner: bool


def read_stratum(payload: bytes) -> StratumMessage | None:
    """Tek satırlık Stratum çağrısını okur; başka JSON trafiğinde None."""
    if payload[:1] != b"{":
        return None
    line = payload[:_MAX_SCAN]
    match = _METHOD.search(line)
    if match is None:
        # Tek başına madencilik kanıtı değildir: her JSON-RPC sunucusu böyle yanıt verir.
        return StratumMessage(RESULT, False) if _RESULT.search(line) and b'"id"' in line else None
    method = match.group(1)
    if method in _MINER_METHODS:
        return StratumMessage(method.decode("ascii"), True)
    if method in _POOL_METHODS:
        return StratumMessage(method.decode("ascii"), False)
    # Monero ailesinin adları geneldir; başka uygulamalar da `login` ve `job` kullanır.
    if method == b"login" and b'"pass"' in line and b'"agent"' in line:
        return StratumMessage("login", True)
    if method == b"job" and b'"blob"' in line and b'"job_id"' in line:
        return StratumMessage("job", False)
    return None


def starts_stratum(payload: bytes) -> bool:
    return payload[:1] == b"{"


def measure_stratum(payload: bytes) -> tuple[int, int | None]:
    """Çağrı satır sonunda biter; yöntem adı ilk `_MAX_SCAN` baytta aranır."""
    return int(b"\n" not in payload and len(payload) < _MAX_SCAN), None
