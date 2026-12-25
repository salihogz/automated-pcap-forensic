# modules/rules/http_common.py
"""
Şifresiz HTTP'ye bakan kuralların ortak yardımcıları: istek-yanıt eşleştirme,
adres/dosya adı okuma ve çalıştırılabilir dosya imzası.

EŞLEŞTİRMENİN SINIRI: `PacketInfo` TCP sıra numarasını taşımaz; yanıt, isteğe yalnız
paket sırasıyla bağlanır. Yanlış eşleşme temiz bir isteği suçlayabileceği için
belirsizlik başlayınca o bağlantıda eşleştirme tamamen bırakılır.
"""
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Final
from urllib.parse import unquote

from modules.app_layer.http import HttpMessage, escape_text
from modules.app_layer.http_streams import split_messages
from modules.models import PacketInfo
from modules.rules.connections import ConnectionKey, connection_key, is_initial_syn

_MAX_NAME: Final[int] = 255
# Okuyucu değeri `***` yapar, alan adı kalır. Token ve api_key alanları neredeyse her
# sitede vardır; yalnız parola adları aranır. `count_of_passback` reklam sayacıdır.
_PASSWORD_FIELD: Final = re.compile(
    r"(?:pass(?!back|ag|eng|ive)|pwd|psw|parola|ifre|(?<![a-z0-9])pw)[^&*,]{0,40}\*\*\*", re.IGNORECASE
)
# Ölçüm betikleri sayfanın genişlik ve yüksekliğini `pw=..&ph=..` diye gönderir.
_PAGE_WIDTH: Final[str] = "pw=***&ph="


@dataclass(frozen=True, slots=True)
class HttpExchange:
    """Bir istek ve yanıtı. Eşi bilinmeyen ya da görülmeyen taraf None'dır."""

    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    # İsteğin zamanı; istek bilinmiyorsa yanıtın zamanı.
    epoch_time: float
    request: HttpMessage | None
    response: HttpMessage | None
    # Yanıt, bağlantıdaki bir önceki yanıtın aynısı: yeniden iletim olabilir ve
    # o zaman bu isteğe AİT DEĞİLDİR.
    repeated_response: bool = False


@dataclass(slots=True)
class _Connection:
    pending: tuple[PacketInfo, HttpMessage] | None = None
    # Tek pakette art arda gönderilmiş istekler ve şimdiye kadar gelen yanıtları.
    batch: list[tuple[PacketInfo, HttpMessage]] = field(default_factory=list)
    answers: list[tuple[PacketInfo, HttpMessage]] = field(default_factory=list)
    # True ise hangi yanıtın hangi isteğe ait olduğu artık bilinemez.
    lost: bool = False
    last_response: HttpMessage | None = None


def _unpaired_request(item: tuple[PacketInfo, HttpMessage]) -> HttpExchange:
    packet, message = item
    return HttpExchange(
        packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port, packet.epoch_time, message, None
    )


def _read_batch(state: _Connection, packet: PacketInfo, messages: list[HttpMessage]) -> list[HttpExchange]:
    """Tek pakette gelen birden çok istek (pipelining)."""
    exchanges = _close_batch(state)
    if state.pending is not None or state.lost:
        for message in messages:
            exchanges += _read_request(state, packet, message)
        return exchanges
    state.batch = [(packet, message) for message in messages]
    return exchanges


def _read_batch_answer(state: _Connection, packet: PacketInfo, response: HttpMessage) -> list[HttpExchange]:
    """Yanıtlar istek sırasıyla gelir; biri eksikse kalanı kaymış olur. Bu yüzden hepsi gelmeden eşlenmez."""
    if response.status is not None and 100 <= response.status < 200:
        return []
    state.answers.append((packet, response))
    if len(state.answers) < len(state.batch):
        return []
    pairs = list(zip(state.batch, state.answers, strict=True))
    state.batch, state.answers = [], []
    return [replace(_unpaired_request(request), response=answer) for request, (_, answer) in pairs]


def _close_batch(state: _Connection) -> list[HttpExchange]:
    """Yanıtları tamamlanmamış istekleri eşsiz verir."""
    if not state.batch:
        return []
    exchanges = [_unpaired_request(item) for item in state.batch] + [
        HttpExchange(
            packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port, packet.epoch_time, None, response
        )
        for packet, response in state.answers
    ]
    state.batch, state.answers, state.lost = [], [], True
    return exchanges


def _read_request(state: _Connection, packet: PacketInfo, message: HttpMessage) -> list[HttpExchange]:
    waiting = state.pending
    # Aynı pakette iki kez duran istek yeniden iletim değildir, art arda gönderilmiştir.
    if waiting is not None and waiting[0] is not packet and (waiting[0].src_ip, waiting[0].src_port, waiting[1]) == (
        packet.src_ip, packet.src_port, message
    ):
        return []  # yeniden iletim ya da iki kez yakalanmış paket (SPAN portu)
    if waiting is None and not state.lost:
        state.pending = packet, message
        return []
    # Yanıt gelmeden ikinci istek: ya art arda gönderim (pipelining) ya da yakalanamamış
    # bir yanıt. İkisi ayırt edilemez; sonraki yanıtlar bir kaymış olabilir.
    state.pending, state.lost = None, True
    return [_unpaired_request(item) for item in (waiting, (packet, message)) if item is not None]


def _read_response(state: _Connection, packet: PacketInfo, response: HttpMessage) -> list[HttpExchange]:
    if response.status is not None and 100 <= response.status < 200:
        return []  # ara yanıt (100 Continue); asıl yanıt arkadan gelir
    repeated = state.last_response == response
    state.last_response = response
    request = state.pending
    if request is not None and (request[0].src_ip, request[0].src_port) == (packet.dst_ip, packet.dst_port):
        state.pending = None
        epoch_time, message = request[0].epoch_time, request[1]
    else:
        epoch_time, message = packet.epoch_time, None
    return [HttpExchange(
        packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port, epoch_time, message, response, repeated
    )]


def pair_exchanges(packets: list[PacketInfo]) -> list[HttpExchange]:
    """HTTP istek ve yanıtlarını bağlantı içinde eşler; sonuç zamana göre sıralıdır.

    Hiçbir mesaj yutulmaz: eşi belirsiz istek yanıtsız, eşi belirsiz yanıt isteksiz verilir.
    """
    messages = [
        packet for packet in packets
        if isinstance(packet.app, HttpMessage) and packet.epoch_time > 0
        and packet.src_ip is not None and packet.dst_ip is not None
        and packet.src_port is not None and packet.dst_port is not None
    ]
    if not messages:
        return []
    keys = {connection_key(packet) for packet in messages}
    # Aynı portlar yeniden kullanılınca eski bağlantının yarım kalan isteği yeni yanıtı almamalı.
    # Aynı zaman damgasında SYN önce gelsin diye SYN'ler listenin başındadır (sıralama kararlıdır).
    events = [
        packet for packet in packets
        if is_initial_syn(packet) and packet.epoch_time > 0 and connection_key(packet) in keys
    ]
    events += messages
    events.sort(key=lambda packet: packet.epoch_time)

    exchanges: list[HttpExchange] = []
    connections: dict[ConnectionKey, _Connection] = {}
    for packet in events:
        key = connection_key(packet)
        if not isinstance(packet.app, HttpMessage):
            finished = connections.pop(key, None)
            if finished is not None:
                exchanges += _close_batch(finished)
                if finished.pending is not None:
                    exchanges.append(_unpaired_request(finished.pending))
            continue
        state = connections.setdefault(key, _Connection())
        messages = split_messages(packet.app)
        if len(messages) > 1 and not packet.app.is_response:
            exchanges += _read_batch(state, packet, messages)
            continue
        for message in messages:
            if not message.is_response:
                exchanges += _close_batch(state) + _read_request(state, packet, message)
            else:
                exchanges += (_read_batch_answer if state.batch else _read_response)(state, packet, message)
    for state in connections.values():
        exchanges += _close_batch(state)
        if state.pending is not None:
            exchanges.append(_unpaired_request(state.pending))
    exchanges.sort(key=lambda exchange: exchange.epoch_time)
    return exchanges


def has_password_field(text: str) -> bool:
    """Okuyucunun maskelediği bir parola alanı var mı? (adres ya da istek gövdesi)"""
    return "***" in text and _PASSWORD_FIELD.search(text.replace(_PAGE_WIDTH, "")) is not None


def url_path(target: str | None) -> str:
    """İstek hedefinin yalnız yolu. Sorgu atılır: kişisel veri ve tanınmayan parola orada durur."""
    path = target or "/"
    if path.startswith(("http://", "https://")):  # vekil sunucuya giden istek tam adres taşır
        start = path.find("/", 8)
        path = path[start:] if start >= 0 else "/"
    for separator in "?#;":
        path = path.partition(separator)[0]
    return path or "/"


def file_name(exchange: HttpExchange, *, trust_request: bool = True) -> str:
    """İnen dosyanın adı: sunucunun bildirdiği ad, yoksa adresin son parçası; bilinmiyorsa boş."""
    if exchange.response is not None and exchange.response.disposition_filename:
        name = exchange.response.disposition_filename
    elif exchange.request is not None and trust_request:
        # Tek tur çözme: "%2Eexe" uzantıyı gizlemesin.
        name = escape_text(unquote(url_path(exchange.request.target)[-_MAX_NAME:], errors="backslashreplace"))
    else:
        return ""
    return name.replace("\\", "/").rpartition("/")[2][:_MAX_NAME]


def file_extension(name: str) -> str:
    """Noktasız, küçük harfli uzantı. Windows sondaki nokta ve boşluğu attığı için onlar da atılır."""
    stem, dot, extension = name.rstrip(" .").rpartition(".")
    return extension.lower() if dot and stem else ""


def media_type(message: HttpMessage) -> str:
    """Content-Type'ın parametresiz, küçük harfli hali."""
    return (message.content_type or "").partition(";")[0].strip().lower()


def executable_kind(magic: bytes) -> str | None:
    """Gövdenin ilk 8 baytından çalıştırılabilir dosya türü; tanınmıyorsa None."""
    # "MZ" iki harftir ve düz metin de böyle başlayabilir; gerçek başlıkta sıfır bayt bulunur.
    if magic[:2] == b"MZ" and b"\0" in magic[2:]:
        return "Windows (MZ)"
    if magic[:4] == b"\x7fELF":
        return "Linux (ELF)"
    if magic[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macOS (Mach-O)"
    # Java sınıf dosyası da CAFEBABE ile başlar; orada sıradaki sayı sürümdür ve en az 45'tir,
    # Mach-O'da ise mimari sayısıdır ve birkaçı geçmez.
    if magic[:4] == b"\xca\xfe\xba\xbe" and len(magic) >= 8 and 0 < int.from_bytes(magic[4:8]) < 45:
        return "macOS (Mach-O)"
    return None


def status_summary(statuses: Iterable[int | None]) -> list[str]:
    """Durum kodu dağılımı, çoktan aza: ["404: 30", "yanıt görülmedi: 2"]."""
    return [
        f"{'yanıt görülmedi' if status is None else status}: {count}"
        for status, count in Counter(statuses).most_common(10)
    ]
