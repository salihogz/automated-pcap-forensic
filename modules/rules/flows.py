# modules/rules/flows.py
"""
Paketleri bağlantılara (akış) toplayan ortak yardımcı.

Tek tek paketlere bakan bir kural "ne sıklıkla bağlanıyor", "ne kadar sürdü",
"hangi yönde ne kadar veri gitti" sorularını yanıtlayamaz. Akışlar bu soruların
ortak zeminidir; kurallar onları `DetectionContext.flows` ile okur.

Bu dosya `modules/` altında DEĞİL `modules/rules/` altındadır: `connections`
yardımcılarını kullanır ve onları içe aktarmak `rules` paketini, o da `context`
üzerinden yine bu dosyayı yükler; dışarıda olsaydı içe aktarma döngüye girerdi.
"""
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import pairwise

import config
from modules.models import PacketInfo
from modules.rules.connections import ConnectionKey, connection_key, is_initial_syn


@dataclass(slots=True)
class Flow:
    """Tek bir TCP bağlantısı ya da UDP konuşması.

    `sent_*` başlatandan hedefe, `received_*` hedeften başlatana olan yöndür.
    Bayt sayıları paketin hat üzerindeki tam boyudur, yalnız taşınan veri değil.
    """

    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    first_seen: float
    last_seen: float
    # False ise kayıt bağlantının ortasında başlamıştır; `first_seen` o zaman
    # bağlantının değil kaydın başlangıcını gösterir. UDP'de hep False'tur.
    saw_start: bool = False
    # SYN'e SYN-ACK ile yanıt verildi mi?
    established: bool = False
    # FIN ya da RST görüldü mü?
    closed: bool = False
    sent_packets: int = 0
    received_packets: int = 0
    sent_bytes: int = 0
    received_bytes: int = 0

    @property
    def epoch_time(self) -> float:
        """Kayan pencere yardımcıları (`windows.py`) olayın zamanını bu adla okur."""
        return self.first_seen

    @property
    def duration(self) -> float:
        return self.last_seen - self.first_seen


def _in_time_order(packets: list[PacketInfo]) -> Iterable[PacketInfo]:
    """Paketleri zaman sırasında verir; zaten sıralıysa listeyi kopyalamaz.

    Birden çok arayüzden alınan ya da birleştirilen kayıtlarda sıra bozulabilir
    ve bir SYN-ACK kendi SYN'inden önce gelirse bağlantı kurulmamış görünürdü.
    """
    if all(earlier.epoch_time <= later.epoch_time for earlier, later in pairwise(packets)):
        return packets
    return sorted(packets, key=lambda packet: packet.epoch_time)


def _open_flow(packet: PacketInfo, flags: str) -> Flow:
    """İlk paketinden bir akış açar; yön kuralı `collect_flow_initiators` ile aynıdır."""
    source, target = (packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)
    if "S" in flags and "A" in flags:
        source, target = target, source
    return Flow(
        packet.transport_protocol, *source, *target,
        first_seen=packet.epoch_time, last_seen=packet.epoch_time,
        saw_start=is_initial_syn(packet),
    )


def _starts_new_flow(flow: Flow, packet: PacketInfo) -> bool:
    """Aynı uç noktalar arasındaki bu paket yeni bir akışa mı ait?

    TCP yalnız SESSİZLİK yüzünden bölünmez, yeni bir SYN de gerekir. Yarım
    saatte bir paket gönderen tek ve uzun bir bağlantı, sessizlikte bölündüğünde
    CTU-13 kayıtlarında kusursuz düzenli onlarca bağlantı gibi görünüyordu.

    SYN tek başına da yetmez: yanıt alamayan SYN aynı uç noktalardan defalarca
    yeniden gönderilir ve bunlar tek bir bağlantı denemesidir.
    """
    idle = packet.epoch_time - flow.last_seen
    if flow.protocol == "UDP":
        return idle > config.FLOW_UDP_IDLE_SECONDS
    return is_initial_syn(packet) and (flow.closed or idle > config.FLOW_TCP_IDLE_SECONDS)


def build_flows(packets: list[PacketInfo]) -> list[Flow]:
    """TCP ve UDP paketlerini akışlara toplar; akışlar başlangıç zamanına göre sıralıdır.

    Adresi, portu ya da zamanı olmayan paketler (ilk olmayan IP parçaları dahil)
    hiçbir bağlantıya güvenle atanamaz ve sayılmaz.
    """
    flows: list[Flow] = []
    current: dict[tuple[str, ConnectionKey], Flow] = {}

    for packet in _in_time_order(packets):
        if (
            packet.transport_protocol not in ("TCP", "UDP")
            or packet.src_ip is None or packet.dst_ip is None
            or packet.src_port is None or packet.dst_port is None
            or packet.epoch_time <= 0
        ):
            continue

        flags = packet.tcp_flags or ""
        key = (packet.transport_protocol, connection_key(packet))
        flow = current.get(key)
        if flow is None or _starts_new_flow(flow, packet):
            flow = current[key] = _open_flow(packet, flags)
            flows.append(flow)

        flow.last_seen = packet.epoch_time
        if (packet.src_ip, packet.src_port) == (flow.src_ip, flow.src_port):
            flow.sent_packets += 1
            flow.sent_bytes += packet.length
        else:
            flow.received_packets += 1
            flow.received_bytes += packet.length
            if flow.saw_start and "S" in flags and "A" in flags:
                flow.established = True
        if "F" in flags or "R" in flags:
            flow.closed = True

    return flows
