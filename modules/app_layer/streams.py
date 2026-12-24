# modules/app_layer/streams.py
"""
Automated PCAP Forensic Analysis Tool - TLS el sıkışmasını parçalardan birleştirme.

Sertifika hemen her zaman, kuantum sonrası anahtar taşıyan ClientHello ise çoğu zaman
birden çok TCP parçasına bölünür. Tam bir TCP birleştirici milyonlarca bağlantıda
belleği tüketirdi; burada her yönün yalnız el sıkışma başlangıcı, sınırlı süre tutulur.
"""
from collections.abc import Hashable

from modules.app_layer.tls import (
    CLIENT_HELLO,
    HANDSHAKE_RECORD,
    MESSAGE_HEADER,
    RECORD_HEADER,
    SERVER_HELLO,
    TLS13,
    read_server_hello,
)

# Gerçek sertifika zincirleri 3-6 KB; 16 KB uzun kurumsal zincirlere de yeter.
MAX_STREAM_BYTES = 16_384
# En kötü durumda 4096 x 16 KB = 64 MB. Aynı anda yarım duran el sıkışma sayısı çok daha azdır.
MAX_CONNECTIONS = 4096
# Bir baytlık binlerce sırasız parçayla sözlük şişirilemesin.
_MAX_PENDING_SEGMENTS = 64
# Başlangıcı görülmemiş yönde bekletilen parça: TLS olmayan her bağlantının ilk
# paketleri de buraya düşer, bu yüzden hem parça hem bağlantı sayısı küçük tutulur.
_MAX_WAITING_SEGMENTS = 3
_MAX_WAITING_CONNECTIONS = 1024
_MAX_FINISHED = 65_536

_SEQUENCE_SPACE = 1 << 32
_MAX_RECORD = 16_384 + 2048
# Sürüm, rastgele değer ve boş alanlar. AES-GCM ile şifreli Finished kaydı 8 baytlık sayaçla
# başlar; sayacın ilk baytı 1/2 olunca "uzunluğu 0 olan hello" gibi görünüyordu.
_MIN_HELLO = 38

type Segment = tuple[int, bytes]


def _starts_handshake(payload: bytes) -> bool:
    """
    Yük ClientHello/ServerHello kaydıyla mı başlıyor? Kayıt başlığından kısa parçada
    eldeki kadarına bakılır: engel aşma araçları ClientHello'yu bilerek ilk baytlarda böler.
    """
    return (
        payload[0] == HANDSHAKE_RECORD
        and (len(payload) < 2 or payload[1] == 3)
        and (len(payload) <= RECORD_HEADER or payload[RECORD_HEADER] in (CLIENT_HELLO, SERVER_HELLO))
    )


class _Direction:
    """Tek yönün birleştirme durumu. Sıradaki veri hemen işlenir, yalnız sırasız parça saklanır."""

    __slots__ = ("done", "handshake", "header", "message_end", "pending", "received", "record_left", "start")

    def __init__(self, start: int) -> None:
        self.start = start
        self.received = 0
        self.pending: dict[int, bytes] = {}
        self.header = bytearray()
        self.record_left = 0
        self.handshake = bytearray()
        self.message_end = 0
        self.done = False

    def feed(self, seq: int, payload: bytes) -> bytes | None:
        offset = (seq - self.start) % _SEQUENCE_SPACE
        if offset >= _SEQUENCE_SPACE // 2:
            offset -= _SEQUENCE_SPACE
        if offset < 0:
            payload, offset = payload[-offset:], 0
        payload = payload[:max(0, MAX_STREAM_BYTES - offset)]
        if offset > self.received:
            self._hold(offset, payload)
            return None
        result = self._append(offset, payload)
        while not self.done and self.pending:
            offset = min(self.pending)
            if offset > self.received:
                break
            result = self._append(offset, self.pending.pop(offset))
        return result

    def _hold(self, offset: int, payload: bytes) -> None:
        """Boşluğun ötesindeki parçayı saklar; aynı yerden başlayanların uzunu kalır."""
        known = len(self.pending.get(offset, b""))
        if len(payload) <= known or (not known and len(self.pending) >= _MAX_PENDING_SEGMENTS):
            return
        # Örtüşen parçalarla yön başına bellek sınırı aşılmasın.
        if sum(map(len, self.pending.values())) - known + len(payload) <= MAX_STREAM_BYTES - self.received:
            self.pending[offset] = payload

    def _append(self, offset: int, payload: bytes) -> bytes | None:
        fresh = payload[self.received - offset:]  # daha önce gelen bayt değiştirilmez
        self.received += len(fresh)
        self._read_records(fresh)
        if not self.done:
            self._read_messages()
        if self.received >= MAX_STREAM_BYTES:
            self.done = True
        # Hiç mesaj tamamlanmadıysa sonuç yok. Sınırda kesilen zincirin yaprağı ise okunabilir.
        return bytes(self.handshake) if self.done and self.message_end else None

    def _read_records(self, data: bytes) -> None:
        position = 0
        while position < len(data):
            if not self.record_left:
                needed = RECORD_HEADER - len(self.header)
                self.header += data[position:position + needed]
                position += needed
                if len(self.header) < RECORD_HEADER:
                    return
                self.record_left = int.from_bytes(self.header[3:5])
                valid = (
                    self.header[0] == HANDSHAKE_RECORD and self.header[1] == 3
                    and 0 < self.record_left <= _MAX_RECORD
                )
                self.header.clear()
                if not valid:
                    # Şifreli bölüm başladı (oturum sürdürme, TLS 1.3): açık mesaj gelmeyecek.
                    self._read_messages()
                    self.done = True
                    return
                continue
            chunk = data[position:position + self.record_left]
            self.handshake += chunk
            self.record_left -= len(chunk)
            position += len(chunk)

    def _read_messages(self) -> None:
        while not self.done and len(self.handshake) >= self.message_end + MESSAGE_HEADER:
            start = self.message_end
            kind = self.handshake[start]
            end = start + MESSAGE_HEADER + int.from_bytes(self.handshake[start + 1:start + 4])
            if not start and (
                kind not in (CLIENT_HELLO, SERVER_HELLO)
                or not MESSAGE_HEADER + _MIN_HELLO <= end <= MAX_STREAM_BYTES
            ):
                self.done = True                  # başlangıca benzeyen şifreli veri; bekletme
                return
            if len(self.handshake) < end:
                return
            self.message_end = end
            if kind != SERVER_HELLO:
                # ClientHello tek başına yeter; sunucuda sertifika ya da onun yerine gelen mesaj son duraktır.
                self.done = True
            else:
                hello = read_server_hello(bytes(self.handshake[start:end]))
                self.done = hello is None or hello.negotiated_version == TLS13
        if self.done:
            del self.handshake[self.message_end:]


def _remember(table: dict, key: Hashable, value: object, limit: int) -> None:
    """Tabloya ekler; doluysa en eskisini atar."""
    if key not in table and len(table) >= limit:
        del table[next(iter(table))]
    table[key] = value


class HandshakeAssembler:
    """
    Bağlantı yönü başına ilk TLS el sıkışmasını birleştirir.

    `feed` istemci yönünde ClientHello'yu; sunucu yönünde ServerHello'yu, açıktaysa
    sertifika mesajıyla birlikte, kayıt başlıkları çıkarılmış olarak BİR kez verir.
    Çıktı doğrudan `read_client_hello`, `read_server_hello` ve `read_certificate`'e verilir.
    """

    def __init__(self, max_connections: int = MAX_CONNECTIONS) -> None:
        self._limit = max(1, max_connections)
        self._active: dict[Hashable, _Direction] = {}
        self._waiting: dict[Hashable, list[Segment]] = {}
        # Biten yön -> başlangıç sırası. Yeniden iletilen parça ikinci bir sonuç üretmesin.
        self._finished: dict[Hashable, int | None] = {}
        # El sıkışması biten yönler (canlı görünüm): bunlarda yalnız yeni bir el sıkışma
        # kaydı ilgilendirir. Metot değil, çünkü her pakette sorulur.
        self.finished = self._finished.keys()

    def feed(self, key: Hashable, seq: int, payload: bytes) -> bytes | None:
        """`key` yönü de içermelidir (kaynak ve hedef uç nokta sıralı)."""
        if not payload:
            return None
        starts = payload[0] == HANDSHAKE_RECORD and _starts_handshake(payload)
        if not starts and key in self._finished:
            return None                           # paketlerin büyük çoğunluğu buradan çıkar
        direction = self._active.get(key)
        if direction is not None and not (
            starts and (seq - direction.start) % _SEQUENCE_SPACE >= MAX_STREAM_BYTES
        ):
            return self._advance(key, direction, seq, payload)
        if not starts:
            self._wait(key, seq, payload)
            return None
        if self._finished.get(key) == seq:
            return None
        # Aynı uçlar yeniden kullanılmış ya da STARTTLS ile şifreye geçilmiş olabilir.
        self._finished.pop(key, None)
        direction = _Direction(seq)
        _remember(self._active, key, direction, self._limit)
        result = self._advance(key, direction, seq, payload)
        for early_seq, early in self._waiting.pop(key, ()):
            if direction.done:
                break
            result = self._advance(key, direction, early_seq, early)
        return result

    def _advance(self, key: Hashable, direction: _Direction, seq: int, payload: bytes) -> bytes | None:
        result = direction.feed(seq, payload)
        if direction.done:
            del self._active[key]
            _remember(self._finished, key, direction.start, _MAX_FINISHED)
        return result

    def _wait(self, key: Hashable, seq: int, payload: bytes) -> None:
        """Başlangıcından önce gelen parçayı kısa süre saklar; başlangıç gelmezse yönü bırakır."""
        segments = self._waiting.get(key)
        if segments is None:
            segments = []
            _remember(self._waiting, key, segments, _MAX_WAITING_CONNECTIONS)
        if len(segments) >= _MAX_WAITING_SEGMENTS:
            del self._waiting[key]
            _remember(self._finished, key, None, _MAX_FINISHED)
            return
        segments.append((seq, payload[:MAX_STREAM_BYTES]))
