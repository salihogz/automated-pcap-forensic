# modules/app_layer/ber.py
"""BER/DER öğe başlığı; SNMP ve Kerberos okuyucuları paylaşır."""


def read_element(data: bytes, offset: int, end: int) -> tuple[int, int, int] | None:
    """(etiket, içeriğin başı, içeriğin sonu). Son, veriyi aşabilir (kesik öğe)."""
    if offset + 2 > end:
        return None
    size, start = data[offset + 1], offset + 2
    if size >= 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4 or start + count > end:  # belirsiz uzunluk (0) iki protokolde de yasaktır
            return None
        size = int.from_bytes(data[start : start + count])
        start += count
    return data[offset], start, start + size
