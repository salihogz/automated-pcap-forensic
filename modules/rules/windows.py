# modules/rules/windows.py
"""Kuralların ortak kayan zaman penceresi taramaları (O(N), saf fonksiyonlar)."""
from collections import defaultdict
from collections.abc import Callable, Hashable, Iterator

from modules.models import PacketInfo


def slide_count_windows(
    sorted_pkts: list[PacketInfo],
    time_window: int,
    threshold: float,
    weight_fn: Callable[[PacketInfo], float] | None = None,
) -> Iterator[tuple[int, int]]:
    """Zamana göre sıralı bir paket listesi üzerinde kayan pencere
    taraması yapar; pencere içindeki toplam AĞIRLIK eşiği karşılarsa
    yarı-açık `[left, right)` indeks aralığını üretir (`sorted_pkts[left:right]`).

    `weight_fn` her paketin pencere toplamına ne kadar katkı yapacağını
    belirler; varsayılan `None` her paketi 1 olarak sayar (saf paket-sayım
    taraması — ICMP flood, SYN flood, failed-TCP ve DNS tunneling bu
    şekilde kullanır).
    Exfiltration kuralı `weight_fn=lambda p: p.length` geçerek AYNI
    pencereleme mekanizmasını byte-toplamı taraması için yeniden kullanır
    (bkz. `_detect_exfiltration`) — mantığı iki kez yazmamak için.

    `right` işaretçisi tüm tarama boyunca yalnızca ileri gider ve hiçbir
    `left` adımında `left`'e sıfırlanmaz; bu yüzden toplam maliyet
    O(N)'dir. (ICMP flood, SYN flood, failed-TCP, DNS tunneling kuralları
    arasında paylaşılan bu döngünün eski, her-`left`-adımında-pencereyi-baştan-
    tarayan hali, tek bir zaman penceresinde binlerce paketin biriktiği
    yoğun trafikte O(N * pencere_boyutu)'ya -pratikte O(N^2)'ye-
    yaklaşıyordu.)
    """
    weight = weight_fn or (lambda _pkt: 1)
    left = 0
    right = 0
    n = len(sorted_pkts)
    window_weight = 0.0

    while left < n:
        window_end = sorted_pkts[left].epoch_time + time_window
        right = max(right, left)
        while right < n and sorted_pkts[right].epoch_time < window_end:
            window_weight += weight(sorted_pkts[right])
            right += 1

        if window_weight >= threshold:
            yield left, right
            for i in range(left, right):
                window_weight -= weight(sorted_pkts[i])
            left = right
        else:
            window_weight -= weight(sorted_pkts[left])
            left += 1


def slide_distinct_windows(
    sorted_pkts: list[PacketInfo],
    time_window: int,
    threshold: int,
    key_fn: Callable[[PacketInfo], Hashable],
) -> Iterator[tuple[int, int, set[Hashable]]]:
    """`slide_count_windows`'un FARKLI DEĞER sayan karşılığı.

    Eşiği karşılayan her pencere için `(left, right, farklı_değerler)` üretir.
    `right` yalnızca ileri gider, bu yüzden maliyet O(N)'dir. Aynı olay için
    çakışan bulgular üretilmesin diye pencere bulunduktan sonra atlanır.
    """
    counts: dict[Hashable, int] = defaultdict(int)
    left = right = 0
    n = len(sorted_pkts)
    while left < n:
        window_end = sorted_pkts[left].epoch_time + time_window
        while right < n and sorted_pkts[right].epoch_time < window_end:
            counts[key_fn(sorted_pkts[right])] += 1
            right += 1

        if len(counts) >= threshold:
            yield left, right, set(counts)
            counts.clear()
            left = right
            continue

        key = key_fn(sorted_pkts[left])
        counts[key] -= 1
        if not counts[key]:
            del counts[key]
        left += 1
