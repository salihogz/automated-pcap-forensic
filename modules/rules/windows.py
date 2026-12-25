# modules/rules/windows.py
"""Kuralların ortak kayan zaman penceresi taramaları (O(N), saf fonksiyonlar)."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Callable, Hashable, Iterator
from itertools import accumulate

from modules.models import PacketInfo


def slide_count_windows(
    sorted_pkts: list[PacketInfo],
    time_window: int,
    threshold: float,
    weight_fn: Callable[[PacketInfo], float] | None = None,
) -> Iterator[tuple[int, int]]:
    """Zamana göre sıralı pakette, toplam AĞIRLIĞI eşiği karşılayan her pencere için yarı açık
    `[left, right)` indeks aralığını üretir.

    `weight_fn` paketin katkısıdır; varsayılan 1 (paket sayımı). Bayt toplamı için
    `lambda p: p.length` verilir (bkz. `detect_exfiltration`).

    `right` yalnız ileri gider, bu yüzden maliyet O(N)'dir; her `left` adımında pencereyi baştan
    taramak yoğun trafikte O(N^2)'ye yaklaşıyordu.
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


class RunningTotal:
    """Zaman aralığındaki bayt toplamı; her pencerede bütün parçaları gezmek 10 MB kaydı bir dakikaya çıkarıyordu."""

    def __init__(self, parts: list[tuple[float, int]]) -> None:
        parts.sort()
        self._times = [moment for moment, _length in parts]
        self._totals = [0, *accumulate(length for _moment, length in parts)]

    def between(self, start: float, end: float) -> int:
        return self._totals[bisect_right(self._times, end)] - self._totals[bisect_left(self._times, start)]
