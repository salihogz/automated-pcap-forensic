# modules/rules/dns_spoofing.py
"""Sahte DNS yanıtı kuralı: SEC-DNS-SPOOF-001."""
import logging
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import islice
from typing import Final

import config
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

_BLOCKED_ADDRESSES: Final[frozenset[str]] = frozenset({"0.0.0.0", "::", "::1"})

_DNS_PORT: Final[int] = 53
_NAME_NOT_FOUND: Final[int] = 3
# Ayna portu aynı paketi iki kez yazabilir; istemcinin gerçek yeniden denemesi
# bundan çok daha geç gelir. Ayrılmazsa her çift kayıt "yeniden deneme" sayılırdı.
_DUPLICATE_SECONDS: Final[float] = 0.05
_MAX_NAME_IN_EVIDENCE: Final[int] = 80
# Tek sorguya gelen on binlerce farklı yanıtın hepsi birbiriyle karşılaştırılırsa 1 MB'lık kayıt
# bir dakika sürüyordu. Gerçek bir çelişki ilk yanıtlarda görülür.
_MAX_COMPARED_ANSWERS: Final[int] = 32

# İstemci adresi ve portu, sunucu, işlem numarası, ad, tip
type _TransactionKey = tuple[str, int, str, int, str, str | None]
type _Pair = tuple[str, str]  # istemci, sunucu


@dataclass(slots=True)
class _Transaction:
    """Tek bir sorgu ve ona gelen birbirinden farklı yanıtlar."""

    started: float
    last_query: float
    query_count: int = 1
    # Yanıtın içeriği -> (ilk görüldüğü paket, iç adres veriyor mu). "Ad yok" yanıtı boş kümedir.
    answers: dict[frozenset[str], tuple[PacketInfo, bool | None]] = field(default_factory=dict)
    is_reported: bool = False


@dataclass(frozen=True, slots=True)
class _Conflict:
    """Aynı sorguya gelen, birbiriyle bağdaşmayan iki yanıt."""

    first: PacketInfo
    second: PacketInfo


def _is_usable(packet: PacketInfo) -> bool:
    return (
        packet.dns_query_name is not None
        and packet.dns_transaction_id is not None
        and packet.transport_protocol == "UDP"  # TCP'de araya yanıt sokmak bağlantıyı ele geçirmeyi gerektirir
        and packet.epoch_time > 0
        and bool(packet.src_ip and packet.dst_ip and packet.src_port and packet.dst_port)
        and (packet.src_port if packet.dns_is_response else packet.dst_port) == _DNS_PORT
    )


def _answer_content(packet: PacketInfo) -> frozenset[str] | None:
    """Karşılaştırılabilir yanıt; hata, kesik ya da adressiz yanıtta None."""
    if packet.dns_answers:
        return frozenset(ip for ip, _name in packet.dns_answers)
    return frozenset() if packet.dns_rcode == _NAME_NOT_FOUND else None


def _find_conflict(transaction: _Transaction, reply: PacketInfo) -> _Conflict | None:
    """Yanıt, aynı sorgunun öncekiyle çelişiyor ve yeniden denemeyle açıklanamıyorsa çakışma."""
    content = _answer_content(reply)
    if transaction.is_reported or content is None or content in transaction.answers:
        return None
    inside = _gives_inside_address(reply)
    # Örtüşen yanıtlar CDN'de olağandır. Saldırgan sahte yanıta gerçek adresi de ekleyerek bunun
    # arkasına saklanabilir; o zaman yanıtlardan yalnız birinde iç ağ adresi vardır.
    earlier = next((
        packet for known, (packet, known_inside) in islice(transaction.answers.items(), _MAX_COMPARED_ANSWERS)
        if not known & content or (None not in (known_inside, inside) and known_inside != inside)
    ), None)
    transaction.answers[content] = reply, inside
    # CDN her soruda başka adres verebilir: iki kez soran iki farklı yanıt alabilir.
    if earlier is None or len(transaction.answers) <= transaction.query_count:
        return None
    transaction.is_reported = True
    return _Conflict(earlier, reply)


def _scan_transactions(
    ctx: DetectionContext,
) -> tuple[dict[_Pair, list[_Conflict]], dict[_Pair, list[PacketInfo]], dict[_Pair, list[float]]]:
    """(çelişen yanıtlar, numarası hiçbir sorguya uymayan yanıtlar, sorgu zamanları)."""
    lifetime = config.DNS_SPOOF_REPLY_SECONDS
    open_queries: dict[_TransactionKey, _Transaction] = {}
    asked_names: set[tuple[str, str, str]] = set()
    query_times: dict[_Pair, list[float]] = defaultdict(list)
    conflicts: dict[_Pair, list[_Conflict]] = defaultdict(list)
    unmatched: dict[_Pair, list[PacketInfo]] = defaultdict(list)

    for packet in sorted(filter(_is_usable, ctx.dns_packets), key=lambda packet: packet.epoch_time):
        name = packet.dns_query_name.lower().rstrip(".")
        now = packet.epoch_time
        if not packet.dns_is_response:
            pair = (packet.src_ip, packet.dst_ip)
            key = (
                packet.src_ip, packet.src_port, packet.dst_ip,
                packet.dns_transaction_id, name, packet.dns_query_type,
            )
            asked_names.add((*pair, name))
            query_times[pair].append(now)
            known = open_queries.get(key)
            if known is None or now - known.started >= lifetime:
                open_queries[key] = _Transaction(now, now)
            else:
                known.query_count += now - known.last_query >= _DUPLICATE_SECONDS
                known.last_query = now
            continue

        pair = (packet.dst_ip, packet.src_ip)
        key = (packet.dst_ip, packet.dst_port, packet.src_ip, packet.dns_transaction_id, name, packet.dns_query_type)
        known = open_queries.get(key)
        if known is not None:
            if now - known.started < lifetime and (conflict := _find_conflict(known, packet)):
                conflicts[pair].append(conflict)
        # Sorgusu hiç görülmeyen ad sayılmaz: yalnız yanıtları gören bir kayıtta ve
        # yansıtma saldırısının kurbanında her yanıt "eşleşmeyen" görünürdü.
        elif (*pair, name) in asked_names:
            unmatched[pair].append(packet)
    return conflicts, unmatched, query_times


def _gives_inside_address(packet: PacketInfo) -> bool | None:
    """Yanıt iç ağ adresi mi veriyor? Karşılaştırılacak adres yoksa None.

    0.0.0.0 ve 127.0.0.1 iç ağ sayılmaz: engelleyen sağlayıcı ya da filtre bu adresi verir,
    kurbanı başka bir makineye götürmez.
    """
    ips = [ip for ip, _name in packet.dns_answers if ip not in _BLOCKED_ADDRESSES and not ip.startswith("127.")]
    return not all(map(is_external_host, ips)) if ips else None


def _points_inside(conflict: _Conflict) -> bool:
    """Yanıtlardan yalnız biri iç ağ adresi mi veriyor?"""
    return {_gives_inside_address(conflict.first), _gives_inside_address(conflict.second)} == {True, False}


def _describe_content(packet: PacketInfo) -> str:
    return ", ".join(sorted(ip for ip, _name in packet.dns_answers)[:3]) or "ad yok"


def _conflict_finding(clients: list[str], server: str, events: list[_Conflict]) -> ThreatFinding:
    first = events[0]
    name = (first.first.dns_query_name or "")[:_MAX_NAME_IN_EVIDENCE]
    # İnternet sağlayıcısı DNS'e araya girip kendi önbelleğinden yanıt verebilir; o da çelişir
    # ama iki yanıt da gerçek sunuculardır (sıradan bir kayıtta 6.000 sorguda ölçüldü). Yerel
    # ağdaki saldırgan ise kurbanı kendi makinesine, yani bir iç adrese yönlendirir.
    inside_count = sum(map(_points_inside, events))
    if not inside_count:
        # Tek tük çelişki, geç kalmış ikinci bir yanıt da olabilir.
        is_repeated = len(events) >= config.DNS_SPOOF_HIGH_CONFLICT_COUNT
        severity = ThreatSeverity.LOW if is_repeated else ThreatSeverity.INFO
    elif inside_count >= config.DNS_SPOOF_HIGH_CONFLICT_COUNT:
        severity = ThreatSeverity.HIGH
    else:
        severity = ThreatSeverity.MEDIUM
    return ThreatFinding(
        rule_id="SEC-DNS-SPOOF-001",
        title="Çelişen DNS Yanıtları",
        severity=severity,
        description=(
            f"{clients[0] if len(clients) == 1 else f'{len(clients)} farklı istemci'} tarafından {server} sunucusuna "
            f"sorulan {len(events)} sorguya, aynı işlem numarasıyla "
            f"birbiriyle bağdaşmayan yanıtlar geldi (örnek: {name}). Yanıtlardan biri yoldaki bir saldırgandan "
            "ya da DNS'e araya giren bir sağlayıcıdan geliyor olabilir; hangisinin sahte olduğu bu kayıttan "
            "söylenemez."
            + (f" {inside_count} sorguda yanıtlardan biri iç ağ adresi veriyor." if inside_count else "")
        ),
        evidence={
            "spoof_type": "Çelişen yanıt",
            "distinct_client_count": len(clients),
            "conflicting_query_count": len(events),
            "inside_answer_count": inside_count,
            "first_answer": _describe_content(first.first),
            "second_answer": _describe_content(first.second),
            "reply_gap_ms": round((first.second.epoch_time - first.first.epoch_time) * 1000, 3),
            "first_seen_epoch": first.first.epoch_time,
            "last_seen_epoch": events[-1].second.epoch_time,
            "sampled_queries": sorted(
                {(event.first.dns_query_name or "").lower()[:_MAX_NAME_IN_EVIDENCE] for event in events}
            )[:10],
        },
        # Sahte yanıt sunucunun adresini taşır; gerçek göndereni paketten bilinemez.
        source=server,
        destination=clients[0] if len(clients) == 1 else None,
        timestamp=first.first.epoch_time,
    )


def _guessing_finding(client: str, server: str, window: list[PacketInfo], id_count: int) -> ThreatFinding:
    first_seen = window[0].epoch_time
    time_window = config.DNS_SPOOF_GUESS_WINDOW_SECONDS
    return ThreatFinding(
        rule_id="SEC-DNS-SPOOF-001",
        title="DNS İşlem Numarası Tahmini",
        severity=ThreatSeverity.HIGH,
        description=(
            f"{client} adresine {time_window} saniye içinde {server} adresinden, sorduğu adlar için {id_count} "
            "farklı YANLIŞ işlem numaralı DNS yanıtı geldi. Bu, önbelleğe sahte kayıt yerleştirmek için numarayı "
            f"deneyerek bulma girişimidir; {server} adresi taklit ediliyor olabilir."
        ),
        evidence={
            "spoof_type": "İşlem numarası tahmini",
            "wrong_id_count": id_count,
            "packet_count": len(window),
            "time_window_seconds": time_window,
            "first_seen_epoch": first_seen,
            "last_seen_epoch": window[-1].epoch_time,
            "sampled_queries": sorted(
                {(packet.dns_query_name or "").lower()[:_MAX_NAME_IN_EVIDENCE] for packet in window}
            )[:10],
        },
        source=server,
        destination=client,
        timestamp=first_seen,
    )


def detect_dns_spoofing(ctx: DetectionContext) -> list[ThreatFinding]:
    """Aynı sorguya gelen çelişen yanıtları ve işlem numarası tahminini bulur.

    Yoldaki saldırgan numarayı görür ve gerçek sunucudan önce yanıt verir; gerçek
    yanıt da geldiği için tek sorguya iki farklı yanıt kalır. Yolu göremeyen
    saldırgan ise numarayı tahmin etmek için çok sayıda yanlış yanıt gönderir.
    """
    logger.info("DNS sahteciliği kuralı çalıştırılıyor...")
    conflicts, unmatched, query_times = _scan_transactions(ctx)
    findings: list[ThreatFinding] = []
    # Araya giren sağlayıcı sunucuya soran HERKESİ etkiler; istemci başına bulgu, tek olayı
    # onlarca satıra böler ve kaydın risk puanını şişirir (46 istemcide ölçüldü).
    harmless: dict[str, dict[str, list[_Conflict]]] = defaultdict(dict)
    for (client, server), events in conflicts.items():
        if any(map(_points_inside, events)):
            findings.append(_conflict_finding([client], server, events))
        else:
            harmless[server][client] = events
    for server, by_client in harmless.items():
        events = sorted((e for found in by_client.values() for e in found), key=lambda e: e.second.epoch_time)
        findings.append(_conflict_finding(sorted(by_client), server, events))

    for (client, server), packets in unmatched.items():
        times = query_times[(client, server)]
        for left, right, ids in slide_distinct_windows(
            packets, config.DNS_SPOOF_GUESS_WINDOW_SECONDS, config.DNS_SPOOF_WRONG_ID_THRESHOLD,
            lambda packet: packet.dns_transaction_id,
        ):
            # Sorguların bir kısmını kaçıran kayıtta yanıtlar da eşleşmez; ama o zaman
            # yanlış numaralar, o sırada görülen sorgulardan çok olmaz. Kaydın tamamındaki
            # sorgular sayılsaydı yoğun bir çözümleyicide saldırı gizlenirdi.
            earliest = packets[left].epoch_time - config.DNS_SPOOF_REPLY_SECONDS
            query_count = bisect_right(times, packets[right - 1].epoch_time) - bisect_left(times, earliest)
            if len(ids) > query_count:
                findings.append(_guessing_finding(client, server, packets[left:right], len(ids)))

    logger.info("DNS sahteciliği kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
