# modules/app_layer/message_streams.py
"""
Automated PCAP Forensic Analysis Tool - Bölünmüş uygulama mesajını birleştirme.

Bir mesajı iki TCP parçasına bölmek ya da parçaları ters sırada göndermek, yalnız tek
pakete bakan okuyucuyu susturmaya yetiyordu: SQL enjeksiyonu, fidye yazılımının yeniden
adlandırması ve PsExec böyle görünmez oluyordu. HTTP, SMB, Kerberos ve Stratum aynı
birleştiriciyi kullanır; aralarındaki fark `Protocol` tanımındadır. (TLS'in kayıt katmanı
farklı olduğundan `streams` ayrıdır; sıralama ikisinde de `segments`indir.)

Her yönde yalnız tek mesajın başı tutulur. Mesaj, ilk baytını taşıyan pakete yazılır:
böylece isteğin zamanı ve yanıtla eşleşmesi değişmez.
"""
from collections.abc import Callable, Hashable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from modules.app_layer.segments import SEQUENCE_SPACE, SegmentBuffer, distance

# En kötü durumda 4096 x 18 KB = 75 MB. Aynı anda yarım duran mesaj sayısı çok daha azdır.
MAX_BUFFER = 18_432
_MAX_OPEN = 4096
_MAX_STREAMS = 16_384
# Tek pakete sığdırılmış istekler (HTTP pipelining).
_MAX_PER_PACKET = 1024
# Yeniden iletimi tanımak için yön başına saklanan son mesajlar ve her birinden saklanan bayt.
_RECENT = 2
_RECENT_BYTES = 2048
_RECENT_PARTS = 8
_MAX_PARTS = 64

type Check = Callable[[], bool]


@dataclass(frozen=True, slots=True)
class Protocol:
    """Birleştiricinin bir protokol hakkında bilmesi gerekenler."""

    # Eldeki baytlardan mesaj; okunamıyorsa None.
    read: Callable[[bytes], Any]
    # Bu baytlar bir mesajın başı olabilir mi? Kısa parçada eldeki kadarına bakılır.
    starts: Callable[[bytes], bool]
    # (okumak için eksik bayt, mesajın bilinen uzunluğu). Uzunluk eldeki bayttan büyük
    # olabilir (gövdenin kalanı beklenmez); nerede bittiği bilinmiyorsa None.
    measure: Callable[[bytes], tuple[int, int | None]]
    # Yalnız bu portlarda aranır; boşsa her portta.
    ports: frozenset[int] = frozenset()
    # Aynı pakette arka arkaya gelen mesajları tek değerde birleştirir ve ayırır.
    join: Callable[[list], Any] | None = None
    split: Callable[[Any], list] | None = None
    # Uzunluğunu yazıp gövdesini göndermeyen mesajın (HEAD yanıtı) ardından yenisi mi başlıyor?
    restarts: Callable[[bytes, bytes], bool] = field(default=lambda _buffer, _payload: False)


class _Message:
    """Tek bir mesajın eldeki baytları ve hangi parçadan geldikleri."""

    __slots__ = ("buffer", "ordinal", "parts", "position", "protocol", "segments", "shown")

    def __init__(self, protocol: Protocol | None, start: int, position: int, ordinal: int = 0) -> None:
        self.protocol = protocol
        self.position = position
        self.ordinal = ordinal
        self.segments = SegmentBuffer(start, MAX_BUFFER)
        self.buffer = bytearray()
        # (ilk bayt, son bayt, paket konumu, sağlama denetimi)
        self.parts: list[tuple[int, int, int, Check | None]] = []
        self.shown: Any = None

    @property
    def start(self) -> int:
        return self.segments.start

    def feed(self, sequence: int, payload: bytes, position: int, check: Check | None) -> bool:
        """Parçayı yerine koyar; daha önce gelen baytla çelişiyorsa True."""
        offset = distance(sequence, self.start)
        if offset < 0:
            payload, offset = payload[-offset:], 0
        payload = payload[:MAX_BUFFER - offset]
        end = offset + len(payload)
        contested = False
        for first, last, _position, other in self.parts:
            low, high = max(first, offset), min(last, end)
            if low >= high:
                continue
            held = self._held(low, high)
            new = payload[low - offset:high - offset]
            if held is None or held == new:
                continue
            # İki sürümden biri alıcıya hiç ulaşmamıştır. Hatalı sağlamalı parçayı alıcı atar;
            # ikisi de aynı durumdaysa hangisinin işlendiği bilinemez, ilk gelen kalır.
            contested = contested or high - low > 1  # tek bayt: keep-alive sondası
            if check is not None and other is not None and check() and not other():
                self._replace(low, new)
        if len(self.parts) < _MAX_PARTS and payload:
            self.parts.append((offset, end, position, check))
        self.buffer += self.segments.feed(sequence, payload) if offset else self.segments.feed(self.start, payload)
        return contested

    def _held(self, low: int, high: int) -> bytes | None:
        if high <= len(self.buffer):
            return bytes(self.buffer[low:high])
        for first, data in self.segments.pending.items():
            if first <= low and high <= first + len(data):
                return data[low - first:high - first]
        return None

    def _replace(self, low: int, data: bytes) -> None:
        if low + len(data) <= len(self.buffer):
            self.buffer[low:low + len(data)] = data
            return
        for first, held in self.segments.pending.items():
            if first <= low and low + len(data) <= first + len(held):
                self.segments.pending[first] = held[:low - first] + data + held[low - first + len(data):]
                return

    def position_of(self, offset: int) -> int | None:
        """Verilen baytı getiren paketin konumu."""
        return next((position for first, last, position, _ in self.parts if first <= offset < last), None)


class _Stream:
    """Bağlantının tek yönü."""

    __slots__ = ("body_start", "expected", "opened", "recent")

    def __init__(self, expected: int | None = None) -> None:
        # Sıradaki mesajın başlaması gereken yer: SYN'in ardı ya da son mesajın bittiği yer.
        self.expected = expected
        # Son mesajın başı: bununla `expected` arasındaki baytlar o mesajın gövdesidir.
        self.body_start: int | None = None
        self.opened: _Message | None = None
        self.recent: list[_Message] = []


class MessageAssembler:
    """Bölünmüş, sırasız ve art arda gelen mesajları okur.

    Çağıran her paketten önce `position`ı ayarlar. `feed` o pakette başlayıp hemen
    okunabilen mesajı döndürür; sonradan tamamlananlar kayıt bitince `settle` ile verilir.
    """

    def __init__(self, protocols: Iterable[Protocol]) -> None:
        self.position = 0
        # Aynı baytların iki farklı içerikle geldiği parça sayısı; delil notuna yazılır.
        self.contested = 0
        self._protocols = tuple(protocols)
        self._streams: dict[Hashable, _Stream] = {}
        self._open: dict[Hashable, None] = {}
        self._later: list[tuple[int, int, Protocol, Any]] = []
        # İzlenen yönler (canlı görünüm); her pakette sorulduğu için metot değildir.
        self.tracked = self._streams.keys()

    def begin(self, key: Hashable, sequence: int) -> None:
        """SYN görüldü: ilk veri baytı `sequence`tedir.

        Yarım duran mesaj burada kapatılmaz; araya sokulan sahte bir SYN isteğin
        kalanını gizleyebilirdi. Yeni bağlantının verisi gelince kapanır.
        """
        stream = self._streams.get(key)
        if stream is None:
            stream = self._add(key)
        elif stream.expected == sequence or any(
            known.start == sequence for known in (stream.opened, *stream.recent) if known is not None
        ):
            return  # yinelenen SYN
        stream.expected, stream.body_start = sequence, None

    def feed(
        self, key: Hashable, sequence: int, payload: bytes, check: Check | None = None
    ) -> tuple[bool, Any]:
        """(parça bu okuyuculardan birine ait mi, bu pakette başlayan ve okunabilen mesaj)."""
        stream = self._streams.get(key)
        while stream is not None and (message := stream.opened) is not None:
            ours = self._continue(key, stream, message, sequence, payload, check)
            if ours is not None:
                return ours, None
            self._finish(key, stream)
        if stream is not None:
            # Gövdenin kuyruğu, ya da yeniden iletilen mesaj, ile yeni mesajın başı aynı parçada olabilir.
            cut = 0 if stream.expected is None else distance(stream.expected, sequence)
            if self._corrects(stream, sequence, payload, check):
                return True, None
            repeated = self._is_repeated(stream, sequence, payload, check)
            if 0 < cut < len(payload) and (repeated or self._pick(key, payload) is None):
                sequence, payload = stream.expected, payload[cut:]
            elif repeated:
                return True, None
            elif (verdict := self._place(key, stream, sequence, payload, check)) is not None:
                return verdict, None
        protocol = self._pick(key, payload)
        if protocol is None:
            if stream is not None:
                self._forget(key)
            return False, None
        found = self._read(key, stream or self._add(key), protocol, sequence, payload, check)
        return bool(found) or protocol.ports != frozenset(), self._join(protocol, found)

    # --- Parçanın yeri ------------------------------------------------------------

    def _continue(
        self, key: Hashable, stream: _Stream, message: _Message, sequence: int, payload: bytes, check: Check | None
    ) -> bool | None:
        """Yarım duran mesaja ekler. Parça ona ait değilse None."""
        offset = distance(sequence, message.start)
        if offset != message.segments.received and stream.expected is not None and (
            0 <= distance(sequence, stream.expected) < MAX_BUFFER
        ):
            return None  # araya yeni bir SYN girmiş; aynı portlarla yeni bağlantı
        if offset >= MAX_BUFFER or (sequence != message.start and message.protocol is not None and (
            message.protocol.restarts(message.buffer, payload)
        )):
            return None
        if offset + len(payload) <= 0:
            return True  # mesajdan önceki bayt: yeniden iletim
        was_waiting = not message.buffer
        self.contested += message.feed(sequence, payload, self.position, check)
        if not message.buffer:
            if message.segments.is_full:
                self._finish(key, stream)
            return False
        if was_waiting:
            message.protocol = self._pick(key, message.buffer)
            message.position = message.position_of(0) if message.position_of(0) is not None else self.position
        elif message.protocol is not None and not message.protocol.starts(message.buffer):
            message.protocol = None  # mesajın başına benzeyen başka bir protokol
        if message.protocol is None:
            self._forget(key)
            return False
        shortfall, _ = message.protocol.measure(message.buffer)
        if shortfall <= 0 or len(message.buffer) >= MAX_BUFFER or message.segments.is_full:
            self._finish(key, stream)
        return True

    def _place(
        self, key: Hashable, stream: _Stream, sequence: int, payload: bytes, check: Check | None
    ) -> bool | None:
        """Yeni bir mesajla başlamayan parçayı ele alır; mesaj başı olabilirse None."""
        if stream.expected is None:
            return None
        ahead = distance(sequence, stream.expected)
        if 0 < ahead < MAX_BUFFER:
            # Bütün bir isteğe benzese de bekletilir: "POST"un P'si ayrı gelince kalan "OST /x"
            # de geçerli bir yöntemdir. Boşluk dolmazsa mesaj `_after_gap` ile yine okunur.
            message = _Message(None, stream.expected, self.position)
            message.feed(sequence, payload, self.position, check)
            stream.expected = stream.body_start = None
            self._set_open(key, stream, message)
            return False
        if ahead + len(payload) <= 0 and stream.body_start is not None and distance(sequence, stream.body_start) >= 0:
            # Bildirilen gövdenin içi. Uzunluk yalan olabilir (HEAD yanıtı, reddedilen
            # yükleme): bütün bir mesaj gibi okunan parça yine de okunur.
            protocol = self._pick(key, payload)
            return None if protocol is not None and protocol.read(payload) is not None else True
        return None

    def _corrects(self, stream: _Stream, sequence: int, payload: bytes, check: Check | None) -> bool:
        """Parça, okunmuş bir mesajın alıcıya ulaşmamış kuyruğunun gerçeği mi? Öyleyse mesaj yeniden okunur."""
        for old in stream.recent:
            offset = distance(sequence, old.start)
            # Saklanan kısmı kesilmiş uzun mesaj yeniden okunamaz.
            if not 0 < offset < len(old.buffer) or old.segments.received > len(old.buffer):
                continue
            before = bytes(old.buffer)
            held = before[offset:offset + len(payload)]
            # Bağlantıyı açık tutan sonda son baytı rastgele bir değerle yineler; çelişki değildir.
            if payload.startswith(held) or (len(payload) == 1 and offset == len(before) - 1):
                continue
            parts = list(old.parts)
            self.contested += old.feed(sequence, payload[:len(held)], self.position, check)
            old.parts = parts
            if old.buffer != before:
                self._later.append((old.position, old.ordinal, old.protocol, old.protocol.read(bytes(old.buffer))))
                return True
        return False

    def _is_repeated(self, stream: _Stream, sequence: int, payload: bytes, check: Check | None) -> bool:
        """Parça, son mesajlardan birinin yeniden iletimi (ya da alıcının atacağı kopyası) mı?"""
        old = next((message for message in stream.recent if message.start == sequence), None)
        if old is None:
            return False
        size = min(len(payload), len(old.buffer))
        if payload[:size] == old.buffer[:size]:
            return True
        self.contested += 1
        other = old.parts[0][3] if old.parts else None
        if check is None or other is None or check() == other():
            # Hangisinin sunucuya ulaştığı bilinemez (ör. kısa TTL'li yem): ikisi de okunur.
            return False
        if other():
            return True
        # Eskisini alıcı atmıştır: ondan okunan mesaj hiç işlenmedi.
        self._later.append((old.position, old.ordinal, old.protocol, None))
        stream.recent.remove(old)
        return False

    def _pick(self, key: Hashable, payload: bytes | bytearray) -> Protocol | None:
        for protocol in self._protocols:
            # Anahtar (kaynak, port, hedef, port) dörtlüsüdür; port yalnız gerekince okunur.
            if protocol.ports and key[1] not in protocol.ports and key[3] not in protocol.ports:
                continue
            if protocol.starts(payload):
                return protocol
        return None

    # --- Okuma --------------------------------------------------------------------

    def _read(
        self, key: Hashable, stream: _Stream, protocol: Protocol | None, sequence: int, payload: bytes,
        check: Check | None,
    ) -> list:
        """Parçadaki art arda mesajlar; sonuncusu yarımsa bekletilir."""
        found: list = []
        offset = 0
        while protocol is not None and len(found) < _MAX_PER_PACKET:
            message = _Message(protocol, (sequence + offset) % SEQUENCE_SPACE, self.position, len(found))
            message.feed(message.start, payload[offset:offset + MAX_BUFFER], self.position, check)
            shortfall, length = protocol.measure(message.buffer)
            item = protocol.read(bytes(message.buffer if length is None else message.buffer[:length]))
            if shortfall > 0 and len(message.buffer) < MAX_BUFFER:
                message.shown = item
                stream.expected = stream.body_start = None
                self._set_open(key, stream, message)
                if item is not None:
                    found.append(item)
                break
            if item is not None:
                found.append(item)
            self._remember(stream, message, length)
            offset += length or len(payload)
            if offset >= len(payload) or protocol.join is None:
                break
            protocol = self._pick(key, payload[offset:offset + MAX_BUFFER])
        return found

    def _finish(self, key: Hashable, stream: _Stream) -> None:
        """Bekleyen mesajı eldeki kadarıyla okur; ardındaki baytları yeni mesaj sayar."""
        message = stream.opened
        while message is not None:
            stream.opened = None
            self._open.pop(key, None)
            protocol, following = message.protocol, None
            if protocol is not None:
                shortfall, length = protocol.measure(message.buffer)
                whole = protocol.read(bytes(message.buffer if length is None else message.buffer[:length]))
                if whole is not None and whole != message.shown:
                    self._later.append((message.position, message.ordinal, protocol, whole))
                if length and protocol.join and len(message.buffer) > length:
                    following = self._following(key, message, length, bytes(message.buffer[length:]))
            following = following or self._after_gap(key, message)
            if protocol is not None and stream.expected is None:  # yeni bir SYN geldiyse onun bildirdiği geçerlidir
                self._remember(stream, message, length if shortfall <= 0 else None)
            if following is not None:
                if stream.body_start is not None:
                    stream.expected = stream.body_start = None
                self._set_open(key, stream, following)
                if following.protocol.measure(following.buffer)[0] > 0 and not following.segments.is_full:
                    return
            message = following

    def _following(self, key: Hashable, message: _Message, offset: int, data: bytes) -> _Message | None:
        """Mesajın `offset`inci baytından başlayan sıradaki mesaj; bekleyen parçalar ona geçer."""
        protocol = self._pick(key, data)
        if protocol is None:
            return None
        position = message.position_of(offset)
        ordinal = 0
        if position is None or position == message.position:
            position, ordinal = message.position, message.ordinal + 1
        following = _Message(protocol, (message.start + offset) % SEQUENCE_SPACE, position, ordinal)
        for first, last, source, check in message.parts:
            if last > offset:
                following.parts.append((max(first - offset, 0), last - offset, source, check))
        following.buffer += following.segments.feed(following.start, data)
        for first, held in message.segments.pending.items():
            following.buffer += following.segments.feed(message.start + first, held)
        return following

    def _after_gap(self, key: Hashable, message: _Message) -> _Message | None:
        """Dolmayan boşluğun ötesinde başlayan mesaj; yakalamada paket kaybolmuş olabilir."""
        pending = message.segments.pending
        for first in sorted(pending):
            data = pending.pop(first)
            if (following := self._following(key, message, first, data)) is not None:
                return following
        return None

    def _remember(self, stream: _Stream, message: _Message, length: int | None) -> None:
        stream.expected = None if length is None else (message.start + length) % SEQUENCE_SPACE
        stream.body_start = None if length is None else message.start
        del message.buffer[_RECENT_BYTES:]
        message.segments.pending.clear()
        message.parts = [part for part in message.parts if part[0] < _RECENT_BYTES][:_RECENT_PARTS]
        stream.recent = [*stream.recent[1 - _RECENT:], message]

    @staticmethod
    def _join(protocol: Protocol, found: list) -> Any:
        if len(found) > 1 and protocol.join is not None:
            return protocol.join(found)
        return found[0] if found else None

    def settle(self, current: Callable[[int], Any]) -> Iterator[tuple[int, Any]]:
        """Sonradan tamamlanan mesajları (konum, o paketin yeni değeri) olarak verir.

        `current` konumdaki paketin şimdiki değerini döndürür.
        """
        while self._open:
            key = next(iter(self._open))
            self._finish(key, self._streams[key])
        changes: dict[int, dict[int, tuple[Protocol, Any]]] = {}
        for position, ordinal, protocol, message in self._later:
            changes.setdefault(position, {})[ordinal] = (protocol, message)
        self._later.clear()
        for position, items in changes.items():
            protocol = next(iter(items.values()))[0]
            now = current(position)
            values = [] if now is None else protocol.split(now) if protocol.split else [now]
            slots = dict(enumerate(values)) | {ordinal: message for ordinal, (_, message) in items.items()}
            yield position, self._join(protocol, [slots[i] for i in sorted(slots) if slots[i] is not None])

    # --- Tablolar -----------------------------------------------------------------

    def _add(self, key: Hashable) -> _Stream:
        if len(self._streams) >= _MAX_STREAMS:
            self._forget(next(iter(self._streams)))
        stream = self._streams[key] = _Stream()
        return stream

    def _forget(self, key: Hashable) -> None:
        stream = self._streams.pop(key)
        while stream.opened is not None:
            self._finish(key, stream)

    def _set_open(self, key: Hashable, stream: _Stream, message: _Message) -> None:
        while len(self._open) >= _MAX_OPEN:
            oldest = next(iter(self._open))
            self._finish(oldest, self._streams[oldest])
        stream.opened = message
        self._open[key] = None
