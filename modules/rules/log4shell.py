# modules/rules/log4shell.py
"""Log4Shell (CVE-2021-44228) denemesi ve geri bağlantı kuralı: SEC-LOG4SHELL-001."""
import logging
import re
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterator
from typing import Final

import config
from modules.app_layer.http import escape_text
from modules.app_layer.secret_masking import JNDI_ATTACK
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.web_requests import (
    PATH,
    RequestValue,
    WebHit,
    WebRequest,
    decode_url,
    group_hits,
    hit_evidence,
    make_hit,
    make_masked_hit,
)

logger = logging.getLogger(__name__)

# İç içe gizleme her turda bir kat açılır; sınır, düşmanca bir metnin işi uzatmasını önler.
_MAX_ROUNDS: Final[int] = 64
_MAX_EVENTS: Final[int] = 50
_INNERMOST: Final = re.compile(r"\$\{([^${}]*+)\}")
_MAX_DEPTH: Final[int] = 8
_BRACES: Final = re.compile(r"\$\{|\}")
_JNDI: Final = re.compile(r"\$\{\s*+jndi\s*+:", re.IGNORECASE)
_CALLBACK: Final = re.compile(
    r"\$\{\s*+jndi\s*+:\s*+([a-z]{2,10})\s*+:/{1,3}(\[[0-9a-f:.]{2,64}\]|[^/:}\s]{1,253})(?::(\d{1,5}))?",
    re.IGNORECASE,
)
# Çözülemeyen değişkenin (`${env:USER}`) yerine konur; kurbanın bir bilgisidir.
_UNKNOWN: Final[str] = "?"

type Pair = tuple[str, str]


def _resolve(match: re.Match[str]) -> str:
    """En içteki tek bir `${...}` ifadesinin Log4j'de alacağı değer."""
    inner = match.group(1)
    lowered = inner.lower()
    if lowered.lstrip().startswith("jndi"):
        return match.group()
    if lowered.startswith("lower:"):
        return inner[6:].lower()
    if lowered.startswith("upper:"):
        return inner[6:].upper()
    if lowered.startswith("date:'"):
        return inner[6:].rstrip("'")
    # `${::-j}` ve `${env:YOK:-j}`: değişken yoksa `:-` sonrası kullanılır.
    _, separator, default = inner.partition(":-")
    return default if separator else _UNKNOWN


def _deobfuscate(text: str) -> str:
    """`${${lower:j}ndi:...}` gibi gizlenmiş biçimleri düz `${jndi:...}` yazımına açar."""
    for _ in range(_MAX_ROUNDS):
        resolved = _INNERMOST.sub(_resolve, text)
        if resolved == text:
            break
        text = resolved
    # Bu kadar iç içe ifadeyi yalnız gizlenmek isteyen yazar; yarım kaldı diye susulmaz.
    else:
        return "${jndi:" + text
    depth = deepest = 0
    for brace in _BRACES.finditer(text):
        depth = depth + 1 if brace.group() != "}" else max(0, depth - 1)
        deepest = max(deepest, depth)
    return "${jndi:" + text if deepest > _MAX_DEPTH else text


def _texts(request: WebRequest) -> Iterator[RequestValue]:
    """Aranacak metinler. Log4j her şeyi günlüğe yazar: alan adları ve Host da taşıyıcıdır."""
    message = request.message
    yield RequestValue(PATH, "", decode_url((message.target or "").replace("+", " ")))
    yield RequestValue("host", "", message.host or "")
    # İlk değer yoldur; hedefin tamamı yukarıda bakıldı.
    yield from request.values[1:]


def _locate(request: WebRequest) -> tuple[RequestValue, int, bool] | None:
    """(açılmış değer, ifadenin konumu, gizlenmiş mi); JNDI ifadesi yoksa None."""
    for value in _texts(request):
        if "${" not in value.text:
            continue
        plain = _deobfuscate(value.text)
        if (match := _JNDI.search(plain)) is not None:
            hidden = _JNDI.search(value.text) is None
            return RequestValue(value.location, value.name, plain), match.start(), hidden
    return None


def _inspect(request: WebRequest) -> WebHit | None:
    if (located := _locate(request)) is None:
        return make_masked_hit(request, JNDI_ATTACK)
    # Örnek açılmış metinden alınır: analistin aradığı adres orada okunur.
    value, position, hidden = located
    return make_hit(request, value, position, "Gizlenmiş JNDI ifadesi" if hidden else "Düz JNDI ifadesi")


def _read_callback(request: WebRequest) -> tuple[str, int | None] | None:
    """İfadedeki geri bağlantı sunucusu ve portu; okunamazsa None."""
    if (located := _locate(request)) is None:
        return None
    value, position, _ = located
    if (match := _CALLBACK.match(value.text, position)) is None:
        return None
    # `127.0.0.1#kotu.test` yazımı, yalnız baş kısma bakan eski düzeltmeyi atlatırdı.
    host = match.group(2).rpartition("#")[2].strip("[]").lower().rstrip(".")
    if _UNKNOWN in host:
        # Sızdırılan değer adın başındadır ve bilinemez; geri kalanı saldırganın alan
        # adıdır. Tek etiket kalırsa (`com`) her adla eşleşirdi.
        host = host.rpartition(_UNKNOWN)[2].lstrip(".")
        if "." not in host:
            return None
    return host, int(match.group(3)) if match.group(3) else None


def _parent_names(name: str) -> Iterator[str]:
    """Adın kendisi ve üst adları: `a.b.test` -> `a.b.test`, `b.test`."""
    labels = name.lower().rstrip(".").split(".")
    for index in range(max(1, len(labels) - 1)):
        yield ".".join(labels[index:])


class _CallbackWatch:
    """Denemelerin geri bağlantı adreslerini, hedefin sonraki trafiğiyle eşler."""

    def __init__(self, groups: dict[Pair, list[WebHit]]) -> None:
        # (hedef sunucu, geri bağlantı adresi) -> (grup, deneme zamanı, port)
        self._attempts: dict[Pair, list[tuple[Pair, float, int | None]]] = defaultdict(list)
        for pair, hits in groups.items():
            for hit in hits:
                if (callback := _read_callback(hit.request)) is not None:
                    host, port = callback
                    self._attempts[pair[1], host].append((pair, hit.request.epoch_time, port))

    def _match(self, events: dict[Pair, list[tuple[float, int | None, str]]]) -> dict[Pair, set[str]]:
        """Grup başına, denemeyi süresi içinde izleyen olaylar.

        Deneme başına en çok `_MAX_EVENTS` olaya bakılır; her olayı her denemeyle eşlemek, 2 MB'lık
        kayıtta yarım dakika sürüyordu. Tek olay bile yeterli kanıttır.
        """
        found: dict[Pair, set[str]] = defaultdict(set)
        for key, happened in events.items():
            happened.sort(key=lambda event: event[0])
            # Port yazan ifade yalnız o porta giden bağlantıyla eşleşir (DNS sorgusunun portu yoktur).
            by_port: dict[int | None, list[tuple[float, str]]] = defaultdict(list)
            for moment, port, text in happened:
                by_port[None].append((moment, text))
                if port is not None:
                    by_port[port].append((moment, text))
            has_ports = any(port is not None for _moment, port, _text in happened)
            for pair, sent, port in self._attempts[key]:
                timeline = by_port.get(port if has_ports else None, [])
                first = bisect_left(timeline, (sent,))
                for moment, text in timeline[first : first + _MAX_EVENTS]:
                    if moment - sent < config.LOG4SHELL_CALLBACK_SECONDS:
                        found[pair].add(text)
        return found

    def find(self, ctx: DetectionContext) -> tuple[dict[Pair, set[str]], dict[Pair, set[str]]]:
        """Grup başına (hedefin geri bağlandığı adresler, yalnız DNS'te sorduğu adlar)."""
        if not self._attempts:
            return {}, {}
        connections: dict[Pair, list[tuple[float, int | None, str]]] = defaultdict(list)
        queries: dict[Pair, list[tuple[float, int | None, str]]] = defaultdict(list)
        servers = {server for server, _ in self._attempts}
        # Tek adrese çözülen binlerce adı her akışta yeniden gezmek karesel sürüyordu.
        matching: dict[Pair, list[str]] = {}
        for flow in ctx.flows:
            # SYN'i görülmeyen akışta başlatan taraf tahmindir; hedef suçlanmaz.
            if flow.src_ip not in servers or not flow.saw_start:
                continue
            pair = (flow.src_ip, flow.dst_ip)
            if pair not in matching:
                hosts = {flow.dst_ip}
                for name in ctx.resolved_names.get(flow.dst_ip, ()):
                    hosts.update(_parent_names(name))
                matching[pair] = [host for host in hosts if (flow.src_ip, host) in self._attempts]
            for host in matching[pair]:
                event = (flow.first_seen, flow.dst_port, f"{flow.dst_ip}:{flow.dst_port}")
                connections[flow.src_ip, host].append(event)
        for packet in ctx.dns_packets:
            if packet.dns_query_name is None or packet.dns_is_response or packet.src_ip not in servers:
                continue
            for name in _parent_names(packet.dns_query_name):
                if (packet.src_ip, name) in self._attempts:
                    event = (packet.epoch_time, None, escape_text(packet.dns_query_name)[:120])
                    queries[packet.src_ip, name].append(event)
        return self._match(connections), self._match(queries)


def detect_log4shell(ctx: DetectionContext) -> list[ThreatFinding]:
    """`${jndi:...}` taşıyan istekleri ve hedefin ardından geri bağlanıp bağlanmadığını bulur.

    Denemenin kendisi internette sürekli görülen gürültüdür. Belirleyici olan, hedefin
    ifadedeki adrese KENDİ başlattığı bağlantıdır: açık yoksa sunucu o adresi hiç aramaz.
    """
    logger.info("Log4Shell kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    groups = group_hits(ctx.web_requests, _inspect)
    connected, queried = _CallbackWatch(groups).find(ctx)

    for pair, hits in groups.items():
        src_ip, dst_ip = pair
        connections, names = sorted(connected.get(pair, ())), sorted(queried.get(pair, ()))
        if connections:
            severity = ThreatSeverity.CRITICAL
            note = (
                "Hedef, denemeden sonra ifadede yazan adrese kendisi bağlantı açtı; ifade büyük olasılıkla "
                "çalıştırıldı. Hedefe zararlı kod inmiş olabilir. Yetkili bir zafiyet taraması da bu izi bırakır."
            )
        elif names:
            severity = ThreatSeverity.HIGH
            note = (
                "Hedef, denemeden sonra ifadede yazan adı DNS'te sordu; ifade çalışmış olabilir. Günlükteki "
                "adları çözen bir izleme aracı da aynı sorguyu yapar."
            )
        else:
            severity = ThreatSeverity.MEDIUM
            note = (
                "Kayıtta hedefin ifadedeki adrese bağlandığı görülmedi; bu, açığın bulunmadığını kanıtlamaz. "
                "İnternetten gelen kör taramalar ve yetkili zafiyet taramaları aynı izi bırakır."
            )
        findings.append(
            ThreatFinding(
                rule_id="SEC-LOG4SHELL-001",
                title="Log4Shell (CVE-2021-44228) Denemesi",
                severity=severity,
                description=(
                    f"{src_ip} adresi {dst_ip} adresindeki web sunucusuna JNDI ifadesi taşıyan {len(hits)} istek "
                    f"gönderdi. {note}"
                ),
                evidence=hit_evidence(hits) | {
                    "callback_connections": connections[:10], "callback_dns_queries": names[:10],
                },
                source=src_ip,
                destination=dst_ip,
                timestamp=hits[0].request.epoch_time,
            )
        )

    logger.info("Log4Shell kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
