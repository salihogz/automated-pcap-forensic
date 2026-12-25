# modules/rules/peers.py
"""İstemci-sunucu izlerinin bulgu sayısını patlatmadan makinelere paylaştırılması."""
from collections import defaultdict
from collections.abc import Iterable
from typing import Protocol


class HasEnds(Protocol):
    """İki ucu bilinen iz: el sıkışma, sertifika, mesaj."""

    @property
    def client(self) -> str: ...

    @property
    def server(self) -> str: ...


def collect_peers(hits: Iterable[HasEnds]) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """(sunucu -> istemcileri, istemci -> sunucuları)."""
    clients: dict[str, set[str]] = defaultdict(set)
    servers: dict[str, set[str]] = defaultdict(set)
    for hit in hits:
        clients[hit.server].add(hit.client)
        servers[hit.client].add(hit.server)
    return clients, servers


def group_by_busier_end[Hit: HasEnds](hits: list[Hit]) -> dict[tuple[bool, str], list[Hit]]:
    """(istemci mi, adres) -> izler; her çift, daha çok karşı tarafı olan uca yazılır.

    Yalnız sunucuya göre gruplansa eski bir tarayıcının gezdiği yüzlerce site yüzlerce
    bulgu üretirdi; yalnız istemciye göre gruplansa eski bir sunucunun her ziyaretçisi.
    Eşitlikte sunucu seçilir: sürüme o karar verir, sertifika onundur.
    """
    clients, servers = collect_peers(hits)
    groups: dict[tuple[bool, str], list[Hit]] = defaultdict(list)
    for hit in hits:
        by_client = len(servers[hit.client]) > len(clients[hit.server])
        groups[by_client, hit.client if by_client else hit.server].append(hit)
    return groups
