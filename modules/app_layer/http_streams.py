# modules/app_layer/http_streams.py
"""
Automated PCAP Forensic Analysis Tool - HTTP'nin birleştirme kuralları.

Çoğu istemci POST gövdesini başlıktan ayrı TCP parçasında gönderir, uzun istek satırı da
ilk parçaya sığmaz. Yalnız ilk parça okunduğunda SQL enjeksiyonu, açık parola ve indirilen
programın imzası görünmüyordu. Gövdenin yalnız kurallara giden kısmı beklenir.
"""
import re
from dataclasses import replace

from modules.app_layer.http import HttpMessage, has_start_line, measure_http, read_http
from modules.app_layer.message_streams import MessageAssembler, Protocol

_RESPONSE = b"HTTP/1."
_TOKEN = re.compile(rb"[A-Z][A-Z_-]{2}")
_STARTS = (
    b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"PROPFIND ", _RESPONSE,
)


def _starts_http(payload: bytes) -> bool:
    """İlk satır bölünmüşse eldeki birkaç bayt bir yöntemin başı olabilir mi?"""
    if payload[:1] in (b"\r", b"\n"):
        payload = payload.lstrip(b"\r\n")
        if not payload:
            return True
    if not 65 <= payload[0] <= 90 or (len(payload) > 2 and _TOKEN.match(payload) is None):
        return False  # şifreli paketlerin onda biri büyük harfle başlar; çoğu burada elenir
    return has_start_line(payload) or any(
        start.startswith(payload[:len(start)]) and (len(payload) < len(start) or b"\n" not in payload)
        for start in _STARTS
    )


def _restarts(buffer: bytes, payload: bytes) -> bool:
    """HEAD yanıtı gövde uzunluğunu yazar ama göndermez; ardından yeni bir yanıt başlar."""
    return payload.startswith(_RESPONSE) and buffer.startswith(_RESPONSE)


def _join(messages: list[HttpMessage]) -> HttpMessage:
    first, *rest = messages
    return replace(first, followers=tuple(rest))


def split_messages(message: HttpMessage) -> list[HttpMessage]:
    """Pakette başlayan bütün mesajlar, gönderilme sırasıyla."""
    return [replace(message, followers=()), *message.followers] if message.followers else [message]


HTTP = Protocol(
    read=read_http, starts=_starts_http, measure=measure_http, join=_join, split=split_messages, restarts=_restarts,
)


class HttpAssembler(MessageAssembler):
    """Yalnız HTTP okuyan birleştirici."""

    def __init__(self) -> None:
        super().__init__((HTTP,))
