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
from modules.rules.http_common import HttpExchange, pair_exchanges
from modules.rules.reflection import Reflection, find_reflections
from modules.rules.web_requests import WebRequest, collect_web_requests


class DetectionContext:
    """Paketler ve onlardan türetilen, kurallar arasında paylaşılan haritalar.

    Haritalar ilk kullanıldıklarında kurulur; tek bir kuralı sınayan bir test
    ihtiyaç duymadığı haritanın maliyetini ödemez. Kurallar bu nesneyi ve
    içindekileri DEĞİŞTİRMEZ; aynı veriyi sonraki kural da okur.
    """

    def __init__(self, packets: list[PacketInfo]) -> None:
        self.packets = packets
        self._messages: dict[type, list[PacketInfo]] = {}

    @cached_property
    def app_packets(self) -> list[PacketInfo]:
        """Uygulama bilgisi okunmuş paketler. İçeriğe bakan 20 kadar kural bütün kaydı dolaşmasın."""
        return [packet for packet in self.packets if packet.app is not None]

    def messages(self, kind: type) -> list[PacketInfo]:
        """İki ucu ve zamanı bilinen, uygulama bilgisi `kind` türünde olan paketler; zaman sırasında."""
        if kind not in self._messages:
            self._messages[kind] = sorted(
                (
                    packet for packet in self.app_packets
                    if isinstance(packet.app, kind) and packet.epoch_time > 0 and packet.src_ip and packet.dst_ip
                ),
                key=lambda packet: packet.epoch_time,
            )
        return self._messages[kind]

    @cached_property
    def dns_packets(self) -> list[PacketInfo]:
        """DNS sorusu ya da yanıtı taşıyan paketler."""
        return [
            packet for packet in self.packets
            if packet.dns_query_name is not None or packet.dns_is_response or packet.dns_answers
        ]

    @cached_property
    def resolvers(self) -> set[str | None]:
        """DNS yanıtı veren adresler."""
        return {packet.src_ip for packet in self.dns_packets if packet.dns_is_response}

    @cached_property
    def initiators(self) -> dict[ConnectionKey, Endpoint]:
        """Bağlantı anahtarı -> akışı başlatan uç nokta."""
        return collect_flow_initiators(self.packets)

    @cached_property
    def flows(self) -> list[Flow]:
        """TCP bağlantıları ve UDP konuşmaları, başlangıç zamanına göre sıralı."""
        return build_flows(self.packets)

    @cached_property
    def served_connections(self) -> set[ConnectionKey]:
        """Kurulup iki tarafça kullanılmış TCP bağlantıları (bkz. `Flow.served`)."""
        return {flow.key for flow in self.flows if flow.protocol == "TCP" and flow.served}

    @cached_property
    def resolved_names(self) -> dict[str, set[str]]:
        """IP -> DNS yanıtlarında o IP'ye çözülen bütün adlar (küçük harf)."""
        names: dict[str, set[str]] = defaultdict(set)
        for packet in self.dns_packets:
            for ip, hostname in packet.dns_answers:
                names[ip].add(hostname.lower().rstrip("."))
        return dict(names)

    @cached_property
    def http_exchanges(self) -> list[HttpExchange]:
        """Şifresiz HTTP istekleri ve eşleşen yanıtları, zamana göre sıralı."""
        return pair_exchanges(self.packets)

    @cached_property
    def web_requests(self) -> list[WebRequest]:
        """HTTP istekleri, eşlenen yanıt kodları ve çözülmüş alan değerleriyle, zaman sırasında."""
        return collect_web_requests(self.http_exchanges)

    @cached_property
    def reflections(self) -> list[Reflection]:
        """Yansıtma saldırısının kurbana yanıt yağdırdığı pencereler."""
        return find_reflections(self.packets)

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
        return collect_unique_query_domains(self.dns_packets)
