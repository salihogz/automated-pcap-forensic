# modules/mirror_copies.py
"""
Automated PCAP Forensic Analysis Tool - Aynı paketin ikinci kopyasını ayıklama.

Ayna portu (SPAN) ya da birden çok arayüzü dinleyen yakalama her paketi iki kez yazar.
Bayt sayıları ikiye katlanınca SSH parola denemeleri "deneme için fazla büyük" sayılıyor ve
bulgu tamamen kayboluyordu.

Kopya, IP başlığındaki kimlik numarası dahil birebir aynıdır; yalnız yönlendiricinin
değiştirdiği alanlar (TTL, DSCP, sağlama) farklı olabilir. Gerçek yeniden iletim yeni bir
kimlik numarası taşır ve en erken 200 ms sonra gelir.
"""
from collections import Counter
from collections.abc import Iterable

from modules.models import PacketInfo

# En kısa yeniden iletim süresinin (200 ms) çok altında; yönlendiriciden geçiş bunu aşmaz.
_MAX_DELAY_SECONDS = 0.005
_GENERATION = 4096
# Bir makineden ötekine giden paketlerin en az bu kadarı kopyaysa yakalama çift yapılmıştır
# (tam kopyada yarısı). Altı, tek tük tekrardır ve dokunulmaz.
_MIN_COPY_SHARE = 0.4
# Bir iki özdeş paket hiçbir eşiği etkilemez ve bir yakalama düzenini göstermez.
_MIN_COPIES = 10
# Yakalama düzeni bir paketi 2-4 kez yazar. Daha çok tekrar aynı paketi basan bir araçtır;
# kopya sayılsaydı sel yarıya iner ve eşiğin altına düşerdi.
_MAX_COPIES = 4
_MAX_FLOOD_SHARE = 0.1
# Tek ayna portu paketi İKİ kez yazar. Üç-dört kez yazan düzen (birkaç arayüz birden) iki yönü de
# çoğaltır; yalnız bir yönün çoğalması her paketi dört kez yollayan seldir ve eşiğin altına iniyordu.
_MIN_DEEP_SHARE = 0.1

# Bağlantı türü -> IP başlığının yeri. Linux'un "any" arayüzü ve başlıksız IP kayıtları dahil.
_NETWORK_START = {1: 14, 12: 0, 101: 0, 113: 16, 228: 0, 229: 0, 276: 20}
_VLAN_TYPES = frozenset({b"\x81\x00", b"\x88\xa8", b"\x91\x00"})

type _Seen = dict[bytes, tuple[bytes, int, int, float, int]]  # çerçeve, IP'nin yeri, konum, zaman, kaçıncı


def _is_same(first: bytes, first_start: int, second: bytes, second_start: int) -> bool:
    """İki çerçeve aynı IP paketini mi taşıyor? Çerçeve dolgusu ve yolda değişen alanlar sayılmaz."""
    if first[first_start] >> 4 == 4:
        length = int.from_bytes(first[first_start + 2 : first_start + 4])
        same_header = (
            first[first_start + 2 : first_start + 8] == second[second_start + 2 : second_start + 8]
            and first[first_start + 9] == second[second_start + 9]
        )
        content = 12
    else:
        length = 40 + int.from_bytes(first[first_start + 4 : first_start + 6])
        same_header = first[first_start + 4 : first_start + 7] == second[second_start + 4 : second_start + 7]
        content = 8
    return same_header and (
        first[first_start + content : first_start + length] == second[second_start + content : second_start + length]
    )


class CopyDetector:
    """Paketleri geliş sırasıyla görür, kopya olabilecekleri toplar; karar kaydın sonunda verilir."""

    def __init__(self) -> None:
        self._recent: _Seen = {}
        self._older: _Seen = {}
        self._since = 0.0  # `_recent`in ilk paketinin zamanı
        self._copies: list[tuple[int, int]] = []  # kopyanın ve aslının konumu
        self._deep: list[int] = []  # aynı paketin üçüncü ve dördüncü yazılışı
        self._floods: list[int] = []

    def feed(self, frame: bytes, linktype: int, position: int, epoch_time: float) -> bool:
        """Paket az önce görülen bir paketin birebir aynısı mı?"""
        start = _NETWORK_START.get(linktype)
        if start is None:
            return False
        if linktype == 1:
            while frame[start - 2 : start] in _VLAN_TYPES:
                start += 4
        if len(frame) < start + 20:
            return False
        version = frame[start] >> 4
        if version == 4:
            key = frame[start + 12 : start + 60]
        elif version == 6:
            key = frame[start + 8 : start + 80]
        else:
            return False
        recent = self._recent
        earlier = recent.get(key) or self._older.get(key)
        original, count = position, 1
        if (
            earlier is not None
            and -_MAX_DELAY_SECONDS <= epoch_time - earlier[3] <= _MAX_DELAY_SECONDS
            and _is_same(earlier[0], earlier[1], frame, start)
        ):
            original, count = earlier[2], earlier[4] + 1
            if count <= _MAX_COPIES:
                self._copies.append((position, original))
                if count > 2:
                    self._deep.append(position)
            else:
                self._floods.append(position)
        # İki kuşak yalnız son birkaç milisaniyeyi tutar: çerçevenin kendisi saklandığı için
        # sayı sınırı tek başına yüzlerce MB'a izin verirdi.
        if len(recent) >= _GENERATION or not 0 <= epoch_time - self._since <= _MAX_DELAY_SECONDS:
            self._older, self._recent, self._since = recent, {}, epoch_time
            recent = self._recent
        recent[key] = (frame, start, original, epoch_time, count)
        return count > 1

    def confirm(self, packets: list[PacketInfo]) -> set[int]:
        """Sayımdan çıkarılacak paketlerin konumları.

        Karar makine çifti ve yön başınadır: ayna portu yalnız iki ucu da izlenen konuşmaları
        çiftler, köprülenmiş sanal makinede ise yalnız giden paketler iki kez yazılır.
        """
        if len(self._copies) < _MIN_COPIES:
            return set()

        def pairs(positions: Iterable[int]) -> Counter[tuple[str, ...]]:
            return Counter(map(_hosts, (packets[at] for at in positions)))

        total, copied = pairs(range(len(packets))), pairs(at for at, _original in self._copies)
        flooded, deep = pairs(self._floods), pairs(self._deep)

        def is_deep(hosts: tuple[str, ...]) -> bool:
            return deep[hosts] > copied[hosts] * _MIN_DEEP_SHARE

        confirmed = {
            hosts for hosts, count in copied.items()
            if count >= total[hosts] * _MIN_COPY_SHARE and flooded[hosts] <= count * _MAX_FLOOD_SHARE
            and (not is_deep(hosts) or is_deep(hosts[::-1]))
        }
        return {
            at for at, original in self._copies
            if _hosts(packets[at]) in confirmed and (packets[at].app is None or packets[original].app is not None)
        }


def _hosts(packet: PacketInfo) -> tuple[str, ...]:
    return packet.src_ip or "", packet.dst_ip or ""
