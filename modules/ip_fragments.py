# modules/ip_fragments.py
"""
Automated PCAP Forensic Analysis Tool - IP parçalarını birleştirme.

`nmap -f` TCP başlığını 8 baytlık IP parçalarına böler: port ve bayraklar hiçbir pakette
bütün görünmediği için tarama bulgusuz, rapor TEMİZ çıkıyordu.

Yalnız çelişkisiz datagram birleştirilir. Farklı içerikle örtüşen parçaları güncel
sistemler de atar (Linux, IPv6'da RFC 5722); hangisinin işleneceği hedefe bağlıdır ve
tahmin edilmez. Birleşmeyen parçalar iki ayrı sayıda tutulur: eksik kalan datagramı
alıcı da atar ve tek tük olması olağandır, çelişen ya da sınıra takılan ise incelenmemiş trafiktir.
"""
from collections.abc import Hashable
from dataclasses import dataclass, field

# En kötü durumda 1024 datagram ve 16 MB; aşılınca en eskisi bırakılır.
_MAX_DATAGRAMS = 1024
_MAX_HELD_BYTES = 16 * 1024 * 1024
_MAX_LENGTH = 65_535
# Alıcılar eksik datagramı en geç bu sürede bırakır (RFC 8200 4.5); kimlik numarası sonra yeniden kullanılır.
_TIMEOUT_SECONDS = 60


@dataclass(slots=True)
class _Datagram:
    started: float
    count: int = 0
    held: int = 0
    end: int = 0
    # Dolu 8 baytlık birimler, bit başına bir birim: örtüşme parça sayısından bağımsız sürede bulunur.
    occupied: int = 0
    total: int | None = None
    parts: dict[int, bytes] = field(default_factory=dict)
    # İlk parçayı taşıyan paketin konumu.
    first_position: int | None = None
    broken: bool = False


class FragmentAssembler:
    """Datagramları birleştirir; bellek sınırlıdır."""

    def __init__(self) -> None:
        self.incomplete = 0
        self.rejected = 0
        self._datagrams: dict[Hashable, _Datagram] = {}
        self._held = 0

    def feed(
        self, key: Hashable, offset: int, data: bytes, more: bool, position: int, epoch_time: float
    ) -> tuple[int, bytes] | None:
        """Datagram bu parçayla tamamlandıysa (ilk parçanın konumu, taşıma katmanının bütünü)."""
        datagram = self._datagrams.get(key)
        if datagram is not None and abs(epoch_time - datagram.started) > _TIMEOUT_SECONDS:
            self._drop(key)
            datagram = None
        if datagram is None:
            if len(self._datagrams) >= _MAX_DATAGRAMS:
                self._drop(next(iter(self._datagrams)), rejected=True)
            datagram = self._datagrams[key] = _Datagram(epoch_time)
        datagram.count += 1
        if datagram.broken:
            return None
        if not self._place(datagram, offset, data, more):
            datagram.broken = True
            self._release(datagram)
            return None
        if not offset and datagram.first_position is None:
            datagram.first_position = position
        while self._held > _MAX_HELD_BYTES:
            self._drop(next(iter(self._datagrams)), rejected=True)
        if datagram.held != datagram.total or key not in self._datagrams:
            return None
        del self._datagrams[key]
        whole = b"".join(datagram.parts[at] for at in sorted(datagram.parts))
        self._release(datagram)
        return datagram.first_position, whole

    def _place(self, datagram: _Datagram, offset: int, data: bytes, more: bool) -> bool:
        """Parçayı ekler; datagramla bağdaşmıyorsa False. Birebir aynı parça yinelenebilir."""
        end = offset + len(data)
        if not data or end > _MAX_LENGTH or (more and len(data) % 8):
            return False
        if not more:
            if datagram.total not in (None, end):
                return False
            datagram.total = end
        if datagram.parts.get(offset) == data:
            return True
        units = ((1 << (len(data) + 7) // 8) - 1) << offset // 8
        datagram.end = max(datagram.end, end)
        if datagram.occupied & units or (datagram.total is not None and datagram.end > datagram.total):
            return False
        datagram.occupied |= units
        datagram.parts[offset] = data
        datagram.held += len(data)
        self._held += len(data)
        return True

    def _release(self, datagram: _Datagram) -> None:
        self._held -= datagram.held
        datagram.held = 0
        datagram.parts.clear()

    def _drop(self, key: Hashable, rejected: bool = False) -> None:
        datagram = self._datagrams.pop(key)
        if rejected or datagram.broken:
            self.rejected += datagram.count
        else:
            self.incomplete += datagram.count
        self._release(datagram)

    def finish(self) -> None:
        """Kayıt bitti: tamamlanmayan datagramlar sayılır."""
        for key in list(self._datagrams):
            self._drop(key)
