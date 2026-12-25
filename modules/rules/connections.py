# modules/rules/connections.py
"""
Kuralların ortak bağlantı yardımcıları: yön duyarsız bağlantı anahtarı, akışı
başlatan taraf ve yanıtsız kalan SYN'ler.
"""
import ipaddress
from bisect import bisect_left
from collections import defaultdict
from functools import lru_cache

import config
from modules.models import PacketInfo

type Endpoint = tuple[str, int]
type ConnectionKey = tuple[Endpoint, Endpoint]


@lru_cache(maxsize=65536)
def is_external_host(ip: str) -> bool:
    """Genel ağdaki tekil bir host mu? (multicast grubu ve bozuk adres değildir)

    Önbellek hedefler içindir: sahte kaynaklı bir flood'da her paket yeni bir
    (kaynak, hedef) çiftidir ama hedef hep aynıdır; adres her çift için yeniden
    ayrıştırıldığında bu kural bütün tespit süresinin %40'ını harcıyordu.
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


def share_network(first_ip: str, second_ip: str) -> bool:
    """İki adres aynı yerel ağda mı? (IPv4 /24, IPv6 /64)

    Üniversite ve veri merkezi ağları içeride de genel adres kullanır; orada
    `is_global` "dışarıda" demek değildir.
    """
    first, second = ipaddress.ip_address(first_ip), ipaddress.ip_address(second_ip)
    if first.version != second.version:
        return False
    host_bits = 8 if first.version == 4 else 64
    return int(first) >> host_bits == int(second) >> host_bits


def is_valid_transport_packet(packet: PacketInfo) -> bool:
    """Taşıma katmanı tespiti (Port Scan vb.) için paketin uygunluğunu kontrol eder."""
    if packet.src_ip is None or packet.dst_ip is None:
        return False
    if packet.dst_port is None or packet.dst_port <= 0:
        return False
    if packet.epoch_time is None or packet.epoch_time <= 0:
        return False
    return packet.transport_protocol in ("TCP", "UDP")


def is_initial_syn(packet: PacketInfo) -> bool:
    """Paket, TCP el sıkışmasının ilk adımı (SYN, ACK'siz) mı?

    `tcp_flags == "S"` karşılaştırması YETMEZ: ECN pazarlığı yapan istemciler
    (macOS/iOS varsayılanı) SYN'i ECE+CWR ile gönderir ve bayraklar "SEC"
    olur. Bu SYN'ler SYN kurallarının tümüne görünmezdi; saldırgan iki bit
    ekleyerek flood tespitini atlatabiliyordu.
    """
    flags = packet.tcp_flags or ""
    return packet.transport_protocol == "TCP" and "S" in flags and not set("ARF") & set(flags)


def connection_key(
    packet: PacketInfo,
) -> ConnectionKey:
    """Bir TCP paketini, YÖNDEN BAĞIMSIZ bir bağlantı kimliğine indirger.

    Aynı bağlantının iki yönü (istemci->sunucu SYN ve sunucu->istemci
    SYN-ACK) aynı anahtarı üretmelidir; aksi halde bir SYN'in yanıtlanıp
    yanıtlanmadığı anlaşılamaz. İki uç nokta sıralanarak kanonik hale
    getirilir, böylece yön bilgisi anahtardan düşer.

    `or ""` / `or 0`: None uç nokta değerleri karşılaştırmada TypeError
    fırlatırdı. TCP paketlerinde portlar pratikte hep doludur; bu yalnızca
    bozuk/kısmi bir pakette kuralın çökmemesini garanti eder.
    """
    endpoint_a = (packet.src_ip or "", packet.src_port or 0)
    endpoint_b = (packet.dst_ip or "", packet.dst_port or 0)
    return (endpoint_a, endpoint_b) if endpoint_a <= endpoint_b else (endpoint_b, endpoint_a)


def collect_flow_initiators(packets: list[PacketInfo]) -> dict[ConnectionKey, Endpoint]:
    """Bağlantı anahtarı -> akışı BAŞLATAN uç nokta haritası üretir.

    İlk görülen paketin kaynağı başlatan sayılır; tek istisna SYN-ACK'tir
    (yakalama el sıkışmanın ortasında başlamışsa ilk paket yanıt olabilir).
    """
    initiators: dict[ConnectionKey, Endpoint] = {}
    for packet in packets:
        if packet.transport_protocol not in ("TCP", "UDP") or packet.dst_port is None:
            continue
        key = connection_key(packet)
        if key not in initiators:
            flags = packet.tcp_flags or ""
            source = (packet.src_ip or "", packet.src_port or 0)
            target = (packet.dst_ip or "", packet.dst_port)
            initiators[key] = target if "S" in flags and "A" in flags else source
    return initiators


def collect_tcp_receivers(packets: list[PacketInfo]) -> set[str | None]:
    """Kaydın, kendisine gelen TCP trafiğini gördüğü adresler.

    İstemci burada yoksa kayıt tek yönlüdür: sunucunun susması bağlantının
    kurulmadığını değil, yanıtın yakalanmadığını gösterir.
    """
    return {packet.dst_ip for packet in packets if packet.transport_protocol == "TCP" and not is_initial_syn(packet)}


def _collect_syn_ack_times(
    packets: list[PacketInfo]
) -> dict[ConnectionKey, list[float]]:
    """Bağlantı anahtarı -> SYN-ACK zamanları (artan sırada) haritası üretir.

    Küme değil ZAMAN LİSTESİ tutulur, çünkü "bu bağlantı yanıtlandı mı"
    sorusu zamandan bağımsız sorulamaz: ephemeral portlar çekirdek
    tarafından geri dönüşüme sokulduğu için aynı 4'lü capture içinde
    birden çok kez, farklı sonuçlarla görülebilir (bkz.
    `config.FAILED_TCP_HANDSHAKE_TIMEOUT_SECONDS`).

    SYN-ACK ya da SYN'i izleyen ACK "başarılı yanıt" sayılır. ACK, tek
    yönlü capture'lar içindir (yalnızca giden trafiği gören bir TAP):
    SYN-ACK orada hiç görünmez ama istemcinin ACK'i bağlantının kurulduğunu
    kanıtlar. İstemcinin kendi ACK'i yalnız kayıt istemciye gelen hiçbir TCP
    paketini görmüyorsa ve arkasından bir paket daha geliyorsa sayılır: aksi
    halde tarayıcı her SYN'in ardına bir ACK ekleyerek kuralı susturabiliyordu.
    Bağlantı başına tek ACK tutulur; bellek paket sayısıyla büyümez. RST ile reddedilen bir
    bağlantı bilinçli olarak BAŞARISIZ kabul edilir: port taramasının
    tipik imzası tam olarak budur (SYN -> RST) ve analistin görmek
    isteyeceği şey de odur.
    """
    syn_ack_times: dict[ConnectionKey, list[float]] = defaultdict(list)
    # Yanıt bekleyen bağlantı -> [SYN'i gönderen, gönderenin sonraki paket sayısı].
    awaiting_answer: dict[ConnectionKey, list] = {}
    heard = collect_tcp_receivers(packets)
    for packet in packets:
        if packet.transport_protocol != "TCP":
            continue
        flags = packet.tcp_flags or ""
        if is_initial_syn(packet):
            awaiting_answer[connection_key(packet)] = [(packet.src_ip, packet.src_port), 0]
        elif "A" in flags and "R" not in flags:
            key = connection_key(packet)
            pending = awaiting_answer.get(key)
            if pending is not None and pending[0] == (packet.src_ip, packet.src_port):
                pending[1] += 1
                if packet.src_ip in heard or pending[1] < 2:
                    continue
            elif pending is None and "S" not in flags:
                continue
            syn_ack_times[key].append(packet.epoch_time)
            awaiting_answer.pop(key, None)

    for times in syn_ack_times.values():
        times.sort()
    return syn_ack_times


def collect_answered_services(packets: list[PacketInfo]) -> set[tuple[str | None, str | None, int | None]]:
    """En az bir SYN-ACK ile yanıt vermiş (istemci, sunucu, port) üçlüleri."""
    return {
        (packet.dst_ip, packet.src_ip, packet.src_port)
        for packet in packets
        if packet.transport_protocol == "TCP" and {"S", "A"} <= set(packet.tcp_flags or "")
    }


def _is_answered_within_timeout(
    syn_time: float, syn_ack_times: list[float], timeout: int
) -> bool:
    """SYN'den SONRA ve zaman aşımı içinde bir SYN-ACK var mı?

    `bisect_left` ile O(log n): bir 4'lü için yüzlerce SYN-ACK
    birikebileceğinden (uzun capture'larda port yeniden kullanımı) doğrusal
    arama, kuralın tamamını ikinci dereceden maliyete taşırdı.
    """
    index = bisect_left(syn_ack_times, syn_time)
    return index < len(syn_ack_times) and syn_ack_times[index] <= syn_time + timeout


def collect_failed_syns(packets: list[PacketInfo]) -> list[PacketInfo]:
    """Yanıtsız kalan her bağlantı denemesi için EN ERKEN SYN'i döndürür."""
    # Yanıt zamanları, IP ÇİFTİ KOVALARINDAN BAĞIMSIZ olarak, tüm paketler
    # üzerinden tek bir geçişte toplanır.
    #
    # NEDEN BÖYLE OLMAK ZORUNDA: Bir SYN istemciden sunucuya, ona karşılık
    # gelen SYN-ACK ise sunucudan istemciye gider. Kovalar (src_ip, dst_ip)
    # ile anahtarlandığı için bu iki paket FARKLI kovalara düşer; SYN-ACK
    # aranırken yalnızca SYN'in kendi kovasına bakmak, orada hiçbir zaman
    # SYN-ACK bulunmaması demekti. Sonuç: her SYN "yanıtsız" sayılıyordu ve
    # kural, aynı hedefe 60 saniyede 20+ bağlantı açan HERHANGİ bir istemci
    # için (sıradan bir tarayıcı, yedekleme istemcisi, API çağrısı yapan bir
    # servis) MEDIUM bulgu üretiyordu. Doğrulandı: 25 paket alışverişi tam
    # ve başarılı el sıkışma "25 adet başarısız TCP bağlantı denemesi"
    # olarak raporlanıyordu.
    syn_ack_times = _collect_syn_ack_times(packets)
    handshake_timeout = config.FAILED_TCP_HANDSHAKE_TIMEOUT_SECONDS

    # BAĞLANTI BAŞINA TEK KAYIT: TCP, yanıt alamadığı bir SYN'i aynı
    # 4'lü üzerinden defalarca yeniden gönderir (Linux varsayılanı
    # tcp_syn_retries=6 -> t=0,1,3,7,15,31,63 sn). Her retransmission
    # ayrı bir "deneme" sayılırsa TEK bir başarısız bağlantı 6-7 kez
    # sayılır: güvenlik duvarı tarafından sessizce düşürülen bir
    # servise 4 soket açan sıradan bir istemci, 24 paketle 20'lik eşiği
    # aşıp MEDIUM bulgu üretirdi. Bulgunun "24 adet başarısız bağlantı
    # denemesi" iddiası da gerçekle örtüşmezdi -- gerçek sayı 4'tü.
    # Bağlantı başına EN ERKEN SYN temsilci alınır.
    earliest_syns: dict[tuple[str, ConnectionKey], PacketInfo] = {}
    for pkt in packets:
        if not (
            is_initial_syn(pkt)
            and pkt.src_ip
            and pkt.dst_ip
            and pkt.dst_port
            and pkt.epoch_time > 0
        ):
            continue
        key = connection_key(pkt)
        if _is_answered_within_timeout(
            pkt.epoch_time, syn_ack_times.get(key, []), handshake_timeout
        ):
            continue
        existing = earliest_syns.get((pkt.src_ip, key))
        if existing is None or pkt.epoch_time < existing.epoch_time:
            earliest_syns[(pkt.src_ip, key)] = pkt
    return list(earliest_syns.values())
