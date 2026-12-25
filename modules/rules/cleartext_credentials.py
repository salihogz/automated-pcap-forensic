# modules/rules/cleartext_credentials.py
"""Şifresiz bağlantıyla gönderilen giriş bilgisi (HTTP, FTP, POP3, IMAP, SMTP, Telnet): SEC-CLEARTEXT-CRED-001."""
import logging
import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import chain
from typing import Final

from modules.app_layer.ftp import LoginCommand
from modules.app_layer.http import HttpMessage
from modules.app_layer.http_streams import split_messages
from modules.app_layer.login_steps import LoginStep
from modules.app_layer.mail_login import ImapLogin
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.http_common import has_password_field

logger = logging.getLogger(__name__)

# Adreste tek başına `Pwd=` ölçüm betiklerinde sabit bir değer olabiliyor; yanında
# kullanıcı alanı yoksa giriş bilgisi olduğu kesin değildir. `uid` sayılmaz: aynı betikler
# ziyaretçi numarasını o adla gönderir (n23).
_USER_FIELD: Final = re.compile(
    r"[?&][^=&]{0,20}(?:user|login|mail|kullan|account|uname)[^=&]{0,20}=", re.IGNORECASE
)
# Zararlı yazılım ya da tarayıcı yüzlerce sunucuya başlık gönderebilir; her sunucu ayrı bulgu olmasın.
_MERGE_SERVER_COUNT: Final[int] = 10
_MASK: Final[str] = "***"
_IN_ADDRESS: Final[str] = "adresteki parola alanı"
_IN_LONE_ADDRESS: Final[str] = "adresteki parola adlı alan (kullanıcı alanı yok)"
_IN_BODY: Final[str] = "gövdedeki parola alanı"
_IN_HEADER: Final[str] = "Authorization başlığı"
_WEAK_PLACES: Final[frozenset[str]] = frozenset({_IN_LONE_ADDRESS, _IN_HEADER})
_SERVICES: Final[dict[int, str]] = {
    21: "FTP", 2121: "FTP", 23: "Telnet", 2323: "Telnet", 25: "SMTP", 587: "SMTP", 2525: "SMTP", 110: "POP3",
    143: "IMAP",
}


@dataclass(frozen=True, slots=True)
class _Sent:
    """Parolanın istemciden sunucuya gönderildiği tek bir an."""

    packet: PacketInfo
    client: str
    server: str
    port: int
    places: tuple[str, ...]


def _find_places(request: HttpMessage) -> list[str]:
    """Giriş bilgisinin istekte bulunduğu yerler; değerin kendisi hiçbir yerde kullanılmaz."""
    if not request.has_credentials:
        return []  # isteklerin çoğu burada çıkar
    target, body = request.target or "", request.body_start
    places = []
    if has_password_field(target):
        places.append(_IN_ADDRESS if _USER_FIELD.search(target) else _IN_LONE_ADDRESS)
    if has_password_field(body):
        places.append(_IN_BODY)
    # Maskelenmiş alan hiç yoksa bilgi başlıktadır. Yalnız token maskelenmişse başlığın
    # varlığı bilinemez; o istek sayılmaz.
    if not places and _MASK not in target and _MASK not in body:
        places.append(_IN_HEADER)
    return places


def _collect_http(packets: list[PacketInfo]) -> Iterator[tuple[PacketInfo, bool, list[str]]]:
    for packet in packets:
        if isinstance(packet.app, HttpMessage) and not packet.app.is_response:
            for request in split_messages(packet.app):
                if places := _find_places(request):
                    yield packet, True, places


def _collect_logins(packets: list[PacketInfo]) -> Iterator[tuple[PacketInfo, bool, list[str]]]:
    """FTP, POP3, IMAP, SMTP ve Telnet'te parolanın gönderildiği anlar: (paket, istemciden mi, yer).

    Parola çoğu zaman sunucunun sorusundan SONRA gelir; soru gelmeden yalnız niyet
    vardır (sunucu şifresiz girişi reddetmiş olabilir). Anonim FTP'nin parolası gizli
    değildir. STARTTLS'ten sonrası şifrelidir ve burada zaten görünmez.
    """
    public: set[tuple] = set()  # anonim hesapla konuşan bağlantılar
    asking: set[tuple] = set()  # AUTH gönderilmiş, sunucunun istemesi bekleniyor
    allowed: dict[tuple, PacketInfo] = {}  # sunucu istedi; istemci vazgeçmezse parola gitmiştir
    prompted: set[tuple] = set()  # Telnet parola sorusu ekranda
    for packet in packets:
        app = packet.app
        if not isinstance(app, LoginCommand | LoginStep | ImapLogin):
            continue
        sent = (packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)
        answered = (packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port)
        if isinstance(app, LoginCommand):
            if app.is_public is not None:
                (public.add if app.is_public else public.discard)(sent)
            if app.sends_password and sent not in public:
                yield packet, True, ["PASS komutu"]
        elif isinstance(app, ImapLogin):
            (asking.add if app.awaits_continue else asking.discard)(sent)
            if app.sends_password:
                yield packet, True, ["LOGIN komutu"]
        elif app is LoginStep.PASSWORD_SENT:
            yield packet, True, ["AUTH komutu"]
        elif app is LoginStep.AUTH_STARTED:
            asking.add(sent)
        elif app is LoginStep.CONTINUE and answered in asking:
            # Parola bir sonraki istemci paketindedir; o paket tanınan bir komut değildir.
            asking.discard(answered)
            if answered in allowed:
                yield allowed[answered], False, ["AUTH komutu"]
            allowed[answered] = packet
        elif app is LoginStep.CANCELLED:
            allowed.pop(sent, None)
        elif app is LoginStep.PASSWORD_ASKED:
            prompted.add(answered)
        elif app is LoginStep.NAME_ASKED:
            prompted.discard(answered)
        elif app is LoginStep.TYPED and sent in prompted:
            prompted.discard(sent)
            yield packet, True, ["parola sorusuna yazılan yanıt"]
    for packet in allowed.values():
        yield packet, False, ["AUTH komutu"]


def _collect_sent(packets: list[PacketInfo]) -> list[_Sent]:
    found = []
    for packet, from_client, places in chain(_collect_http(packets), _collect_logins(packets)):
        ends = [(packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)]
        (client, _), (server, port) = ends if from_client else reversed(ends)
        if packet.epoch_time > 0 and client is not None and server is not None and port is not None:
            found.append(_Sent(packet, client, server, port, tuple(places)))
    found.sort(key=lambda item: item.packet.epoch_time)
    return found


def _describe_target(address: str, port: int | None, server_count: int) -> str:
    if port is None:
        return f"{server_count} farklı sunucuya"
    return f"{address} adresindeki {_SERVICES.get(port, 'web')} servisine (port {port})"


def detect_cleartext_credentials(ctx: DetectionContext) -> list[ThreatFinding]:
    """Parolayı şifresiz bağlantıyla alan servisleri bulur; servis başına tek bulgu verir.

    GİZLİLİK: parola, kullanıcı adı, istenen adres ve Host kanıta, açıklamaya ya da loga
    YAZILMAZ; adresin yolunda da kullanıcı adı olabilir. Analist isteği paket numarasından bulur.

    Bu bir saldırı değil açıklıktır: ağı dinleyen herkes parolayı okuyabilir. Parola
    MEDIUM, yalnız HTTP başlığı LOW'dur; çünkü başlığın düz parola (Basic) mı yoksa parolayı
    açık etmeyen bir yöntem (Digest, NTLM) mi olduğu okuyucudan bilinemez.
    """
    logger.info("Şifresiz giriş bilgisi kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    found = _collect_sent(ctx.app_packets)
    servers_by_client: dict[str, set[str]] = defaultdict(set)
    for item in found:
        servers_by_client[item.client].add(item.server)
    # Çok sunucuya gönderen istemci tek bulguda toplanır, ötekiler servis başına.
    groups: dict[tuple[str, int | None], list[_Sent]] = defaultdict(list)
    for item in found:
        by_client = len(servers_by_client[item.client]) >= _MERGE_SERVER_COUNT
        groups[(item.client, None) if by_client else (item.server, item.port)].append(item)

    for (address, server_port), items in groups.items():
        servers = {item.server for item in items}
        clients = {item.client for item in items}
        places = sorted({place for item in items for place in item.places})
        first, last = items[0].packet, items[-1].packet
        certain = not _WEAK_PLACES.issuperset(places)
        findings.append(
            ThreatFinding(
                rule_id="SEC-CLEARTEXT-CRED-001",
                title="Şifresiz Giriş Bilgisi Gönderimi",
                severity=ThreatSeverity.MEDIUM if certain else ThreatSeverity.LOW,
                description=(
                    f"{_describe_target(address, server_port, len(servers))} {len(clients)} istemciden "
                    f"{len(items)} kez şifresiz bağlantı üzerinden giriş bilgisi gönderildi. "
                    f"Bulunduğu yer: {', '.join(places)}. "
                    + (
                        "Trafiği görebilen herkes parolayı okuyabilir. " if certain
                        else "Alanın gerçekten parola olduğu kesin değil; istek incelenmeli. "
                    )
                    + "Değerler rapora bilerek yazılmamıştır."
                ),
                evidence={
                    "request_count": len(items),
                    "distinct_source_count": len(clients),
                    # Rapor aynı sunucunun farklı portlarını bu alanla ayrı olay sayar.
                    **({"target_port": server_port} if server_port is not None else {}),
                    "distinct_host_count": len(servers),
                    "credential_places": places,
                    "sampled_packet_ids": [item.packet.id for item in items[:10]],
                    "first_seen_epoch": first.epoch_time,
                    "last_seen_epoch": last.epoch_time,
                    "sampled_sources": sorted(clients)[:10],
                },
                source=items[0].client if len(clients) == 1 else "VARIOUS",
                destination=address if server_port is not None else None,
                timestamp=first.epoch_time,
            )
        )

    logger.info("Şifresiz giriş bilgisi kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
