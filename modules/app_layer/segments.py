# modules/app_layer/segments.py
"""
Automated PCAP Forensic Analysis Tool - TCP parçalarını sıraya koyma.

TLS el sıkışması (`streams`) ile HTTP, SMB, Kerberos ve Stratum (`message_streams`) aynı
sıralama kurallarını kullanır. Bellek yön başına sınırlıdır; sınırı aşan parça atılır.
"""
from array import array
from ipaddress import ip_address
from sys import byteorder

SEQUENCE_SPACE = 1 << 32
# Bir baytlık binlerce sırasız parçayla sözlük şişirilemesin.
_MAX_PENDING_SEGMENTS = 64
_TCP_NUMBER = 6


def distance(sequence: int, origin: int) -> int:
    """`origin`den `sequence`e işaretli uzaklık; sıra numarasının taşmasını hesaba katar."""
    return (sequence - origin + SEQUENCE_SPACE // 2) % SEQUENCE_SPACE - SEQUENCE_SPACE // 2


class SegmentBuffer:
    """Tek yöndeki parçaları sıralar. Sıradaki veri hemen verilir, yalnız sırasız parça saklanır."""

    __slots__ = ("limit", "pending", "received", "start")

    def __init__(self, start: int, limit: int) -> None:
        self.start = start
        self.limit = limit
        self.received = 0
        self.pending: dict[int, bytes] = {}

    @property
    def is_full(self) -> bool:
        """Bekleyen parça sayısı sınıra ulaştı mı?"""
        return len(self.pending) >= _MAX_PENDING_SEGMENTS

    def feed(self, sequence: int, payload: bytes) -> bytes:
        """Bu parçayla sırası gelen YENİ baytlar. Daha önce gelen bayt değiştirilmez."""
        offset = distance(sequence, self.start)
        if offset < 0:
            payload, offset = payload[-offset:], 0
        payload = payload[:max(0, self.limit - offset)]
        if offset > self.received:
            self._hold(offset, payload)
            return b""
        fresh = payload[self.received - offset:]
        self.received += len(fresh)
        while self.pending and (offset := min(self.pending)) <= self.received:
            more = self.pending.pop(offset)[self.received - offset:]
            self.received += len(more)
            fresh += more
        return fresh

    def _hold(self, offset: int, payload: bytes) -> None:
        """Boşluğun ötesindeki parçayı saklar; aynı yerden başlayanların uzunu kalır."""
        known = len(self.pending.get(offset, b""))
        if len(payload) <= known or (not known and len(self.pending) >= _MAX_PENDING_SEGMENTS):
            return
        # Örtüşen parçalarla yön başına bellek sınırı aşılmasın.
        if sum(map(len, self.pending.values())) - known + len(payload) <= self.limit - self.received:
            self.pending[offset] = payload


def has_valid_checksum(src_ip: str, dst_ip: str, frame: bytes, start: int = 0, end: int | None = None) -> bool:
    """`frame[start:end]` TCP parçasının sağlaması tutuyor mu?

    Tek başına bir paketi elemek için KULLANILMAZ: sağlamayı ağ kartına bırakan makinede
    alınan kayıtta giden her paket hatalı görünür.
    """
    segment = frame[start:end]
    pseudo = (
        ip_address(src_ip).packed + ip_address(dst_ip).packed + len(segment).to_bytes(4) + _TCP_NUMBER.to_bytes(4)
    )
    words = array("H", pseudo + segment + b"\0" * (len(segment) % 2))
    if byteorder == "little":
        words.byteswap()
    return sum(words) % 0xFFFF == 0
