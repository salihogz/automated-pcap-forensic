# modules/rules/context.py
"""
Kuralların ortak girdisi.

Birden çok kuralın ihtiyaç duyduğu haritalar burada BİR KEZ hesaplanır. Her
kural kendi haritasını kursaydı kural sayısı arttıkça paket listesi yeniden ve
yeniden dolaşılır, aynı içerik bellekte birkaç kopya tutulurdu.
"""
from collections import defaultdict
from functools import cached_property

from modules.models import PacketInfo
from modules.rules.connections import (
    ConnectionKey,
    Endpoint,
    collect_answered_services,
    collect_failed_syns,
    collect_flow_initiators,
)
from modules.rules.dns_names import collect_unique_query_domains
from modules.rules.flows import Flow, build_flows


class DetectionContext:
    """Paketler ve onlardan türetilen, kurallar arasında paylaşılan haritalar.

    Haritalar ilk kullanıldıklarında kurulur; tek bir kuralı sınayan bir test
    ihtiyaç duymadığı haritanın maliyetini ödemez. Kurallar bu nesneyi ve
    içindekileri DEĞİŞTİRMEZ; aynı veriyi sonraki kural da okur.
    """

    def __init__(self, packets: list[PacketInfo]) -> None:
        self.packets = packets

    @cached_property
    def initiators(self) -> dict[ConnectionKey, Endpoint]:
        """Bağlantı anahtarı -> akışı başlatan uç nokta."""
        return collect_flow_initiators(self.packets)

    @cached_property
    def flows(self) -> list[Flow]:
        """TCP bağlantıları ve UDP konuşmaları, başlangıç zamanına göre sıralı."""
        return build_flows(self.packets)

    @cached_property
    def resolved_names(self) -> dict[str, set[str]]:
        """IP -> DNS yanıtlarında o IP'ye çözülen bütün adlar (küçük harf)."""
        names: dict[str, set[str]] = defaultdict(set)
        for packet in self.packets:
            for ip, hostname in packet.dns_answers:
                names[ip].add(hostname.lower().rstrip("."))
        return dict(names)

    @cached_property
    def failed_syns(self) -> list[PacketInfo]:
        """Yanıtsız kalan her bağlantı denemesinin en erken SYN'i."""
        return collect_failed_syns(self.packets)

    @cached_property
    def answered_services(self) -> set[tuple[str | None, str | None, int | None]]:
        """Kayıt boyunca en az bir kez yanıt vermiş (istemci, sunucu, port) üçlüleri."""
        return collect_answered_services(self.packets)

    @cached_property
    def query_domains(self) -> dict[str, list[PacketInfo]]:
        """Sorgulanan alan adı (küçük harf) -> paketler; altyapı adları hariç."""
        return collect_unique_query_domains(self.packets)
