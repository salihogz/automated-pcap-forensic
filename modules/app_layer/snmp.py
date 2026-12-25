# modules/app_layer/snmp.py
"""
Automated PCAP Forensic Analysis Tool - SNMP v1 ve v2c mesajı (UDP 161).

Topluluk adı bu sürümlerde açık metin paroladır. Adın kendisi SAKLANMAZ; yalnız bilinen
bir varsayılan olup olmadığı döner. Aksi halde rapor ve JSON çıktısı parola taşırdı.
SNMPv3 topluluk adı kullanmaz, None döner.
"""
from dataclasses import dataclass

_SEQUENCE, _INTEGER, _OCTET_STRING = 0x30, 0x02, 0x04
_VERSIONS = {0: "1", 1: "2c"}
_RESPONSE = 0xA2
_OPERATIONS = {
    0xA0: "GET", 0xA1: "GETNEXT", _RESPONSE: "RESPONSE", 0xA3: "SET", 0xA4: "TRAP",
    0xA5: "GETBULK", 0xA6: "INFORM", 0xA7: "TRAP", 0xA8: "REPORT",
}
_MIN_LENGTH = 8

# Üreticilerin fabrika çıkışı ve kurulum örneklerindeki adlar; tarama araçları önce bunları dener.
_DEFAULT_COMMUNITIES = frozenset({
    b"public", b"private", b"community", b"snmp", b"snmpd", b"cisco", b"admin", b"manager", b"monitor",
    b"default", b"password", b"read", b"write", b"security", b"ilmi", b"cable-docsis",
})
_MAX_DEFAULT_LENGTH = max(map(len, _DEFAULT_COMMUNITIES))


@dataclass(frozen=True, slots=True)
class SnmpMessage:
    """SNMP mesajının işlemi ve topluluk adının varsayılan olup olmadığı."""

    version: str  # "1" ya da "2c"
    operation: str
    is_default_community: bool
    request_id: int | None  # v1 TRAP'te ve kesik mesajda yok
    error_status: int | None  # yalnız yanıtta; 0 = başarılı


def _read_element(data: bytes, offset: int, end: int) -> tuple[int, int, int] | None:
    """BER öğesi: (etiket, içeriğin başı, içeriğin sonu). Son, veriyi aşabilir (kesik öğe)."""
    if offset + 2 > end:
        return None
    size, start = data[offset + 1], offset + 2
    if size >= 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4 or start + count > end:  # belirsiz uzunluk (0) SNMP'de yasaktır
            return None
        size = int.from_bytes(data[start : start + count])
        start += count
    return data[offset], start, start + size


def _read_integer(data: bytes, offset: int, end: int) -> tuple[int, int] | None:
    """(değer, sonraki konum); tamsayı değilse, kesikse ya da 8 bayttan uzunsa None."""
    element = _read_element(data, offset, end)
    if element is None or element[0] != _INTEGER or not 1 <= element[2] - element[1] <= 8 or element[2] > end:
        return None
    return int.from_bytes(data[element[1] : element[2]], signed=True), element[2]


def read_snmp(message: bytes) -> SnmpMessage | None:
    """SNMP v1/v2c mesajını okur; sonu kesikse (parçalanmış büyük yanıt) başı yine okunur."""
    if len(message) < _MIN_LENGTH or message[0] != _SEQUENCE:
        return None
    outer = _read_element(message, 0, len(message))
    if outer is None:
        return None
    end = min(outer[2], len(message))
    version = _read_integer(message, outer[1], end)
    if version is None or version[0] not in _VERSIONS:
        return None
    community = _read_element(message, version[1], end)
    if community is None or community[0] != _OCTET_STRING or community[2] > end:
        return None
    pdu = _read_element(message, community[2], end)
    if pdu is None or pdu[0] not in _OPERATIONS:
        return None

    length = community[2] - community[1]
    is_default = (
        length <= _MAX_DEFAULT_LENGTH and message[community[1] : community[2]].lower() in _DEFAULT_COMMUNITIES
    )
    pdu_end = min(pdu[2], end)
    # v1 TRAP'in ilk alanı nesne kimliğidir; tamsayı okunamaz ve numara None kalır.
    request = _read_integer(message, pdu[1], pdu_end)
    # GETBULK'ta aynı yerde "yinelenmeyen sayısı" durur, hata kodu değildir.
    error = _read_integer(message, request[1], pdu_end) if request and pdu[0] == _RESPONSE else None
    return SnmpMessage(
        version=_VERSIONS[version[0]],
        operation=_OPERATIONS[pdu[0]],
        is_default_community=is_default,
        request_id=request[0] if request else None,
        error_status=error[0] if error else None,
    )
