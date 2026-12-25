# modules/app_layer/http_streams.py
"""
Automated PCAP Forensic Analysis Tool - Bölünmüş HTTP mesajını birleştirme.

Çoğu istemci POST gövdesini başlıktan ayrı TCP parçasında gönderir, uzun istek satırı da
ilk parçaya sığmaz. Yalnız ilk parça okunduğunda SQL enjeksiyonu, açık parola ve indirilen
programın imzası görünmüyordu; saldırganın isteği ikiye bölmesi kuralları susturmaya yetiyordu.

Her yönde yalnız mesajın başı, sınırlı süre tutulur: gövdenin kurallara giden kısmı
gelince mesaj ilk parçasının yerine yazılır ve durum bırakılır.
"""
import re
from collections.abc import Hashable

from modules.app_layer.http import MAX_BODY, MAX_HEAD, HttpMessage, body_shortfall, read_http

_MAX_CONNECTIONS = 4096
_MAX_PENDING_SEGMENTS = 16
_MAX_BUFFER = MAX_HEAD + 2 * MAX_BODY
_SEQUENCE_SPACE = 1 << 32
_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"PROPFIND ")
_RESPONSE = b"HTTP/1."
_PLAUSIBLE = re.compile(rb"(?:[A-Z][A-Z_-]{0,19} +\S|HTTP/1\.\d )")


def _may_start_message(payload: bytes) -> bool:
    """İlk satırın kendisi bölünmüşse eldeki birkaç bayt bir yöntemin başı olabilir mi?"""
    return any(
        start.startswith(payload[:len(start)]) and (len(payload) < len(start) or b"\n" not in payload)
        for start in (*_METHODS, _RESPONSE)
    )


class _Message:
    """Tamamlanmayı bekleyen tek bir mesaj."""

    __slots__ = ("buffer", "first", "pending", "position", "start")

    def __init__(self, position: int, start: int, payload: bytes, first: HttpMessage | None) -> None:
        self.position = position
        self.start = start
        self.buffer = bytearray(payload[:_MAX_BUFFER])
        self.pending: dict[int, bytes] = {}
        self.first = first

    def feed(self, sequence: int, payload: bytes) -> bool:
        """Parçayı yerine koyar; parça bu mesaja ait olamayacak kadar uzaktaysa False."""
        offset = (sequence - self.start) % _SEQUENCE_SPACE
        if offset >= _MAX_BUFFER:
            # Başlangıçtan önceki sıra numarası yeniden iletimdir; yutulur.
            return offset >= _SEQUENCE_SPACE // 2
        if offset > len(self.buffer):
            if len(self.pending) < _MAX_PENDING_SEGMENTS:
                self.pending.setdefault(offset, payload[:_MAX_BUFFER - offset])
            return True
        self.buffer += payload[len(self.buffer) - offset:]
        while self.pending and (offset := min(self.pending)) <= len(self.buffer):
            self.buffer += self.pending.pop(offset)[len(self.buffer) - offset:]
        del self.buffer[_MAX_BUFFER:]
        return True


class HttpAssembler:
    """Bölünmüş mesajları birleştirir; biten mesajlar `completed` listesine düşer.

    `completed` girdisi (konum, mesaj) çiftidir. Konum, mesajın İLK parçasını taşıyan
    paketindir: böylece isteğin zamanı ve yanıtla eşleşmesi değişmez.
    """

    def __init__(self) -> None:
        self.position = 0
        self.completed: list[tuple[int, HttpMessage]] = []
        self._open: dict[Hashable, _Message] = {}
        # Tamamlanan son mesajın başlangıcı; yeniden iletilen başlık yarım bir kopya üretmesin.
        self._done: dict[Hashable, int] = {}
        self.waiting = self._open.keys()

    def feed(self, key: Hashable, sequence: int, payload: bytes) -> tuple[bool, HttpMessage | None]:
        """(parça HTTP'ye ait mi, hemen okunabilen mesaj)."""
        message = self._open.get(key)
        if message is not None:
            # HEAD yanıtı gövde uzunluğunu yazar ama göndermez; ardından yeni bir yanıt başlar.
            new_response = payload.startswith(_RESPONSE) and message.buffer.startswith(_RESPONSE) and (
                sequence != message.start
            )
            if not new_response and message.feed(sequence, payload):
                return self._check(key, message), None
            self._finish(key)
        first = read_http(payload)
        if first is None and not _may_start_message(payload):
            return False, None
        if self._done.get(key) == sequence:
            return True, None
        if first is not None and body_shortfall(payload) <= 0:
            return True, first
        if len(self._open) >= _MAX_CONNECTIONS:
            self._finish(next(iter(self._open)))
        self._open[key] = _Message(self.position, sequence, payload, first)
        return first is not None, first

    def _check(self, key: Hashable, message: _Message) -> bool:
        if len(message.buffer) >= 24 and _PLAUSIBLE.match(message.buffer) is None:
            del self._open[key]  # bir yöntemin baş harfleriyle başlayan başka bir protokol
            return False
        if len(message.buffer) >= _MAX_BUFFER or body_shortfall(message.buffer) <= 0:
            self._finish(key)
        return True

    def _finish(self, key: Hashable) -> None:
        message = self._open.pop(key)
        whole = read_http(bytes(message.buffer))
        if whole is None:
            return
        if len(self._done) >= _MAX_CONNECTIONS:
            del self._done[next(iter(self._done))]
        self._done[key] = message.start
        if whole != message.first:
            self.completed.append((message.position, whole))

    def flush(self) -> None:
        """Kayıt bitti: tamamlanmayan mesajları eldeki kadarıyla verir."""
        for key in list(self._open):
            self._finish(key)
