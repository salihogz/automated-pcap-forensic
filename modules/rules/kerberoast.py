# modules/rules/kerberoast.py
"""Çevrimdışı kırılacak Kerberos bileti toplama kuralı: SEC-KERBEROAST-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Final

import config
from modules.app_layer.kerberos import KerberosMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

_KERBEROS_PORT: Final[int] = 88
_SAMPLE_SIZE: Final[int] = 10
# RC4 ve dışa aktarım sürümü. Anahtar doğrudan paroladan (tuzsuz) türer, kırması AES'ten çok hızlıdır.
_RC4_TYPES: Final[frozenset[int]] = frozenset({23, 24})

# Bu adlar olağan olarak BİLGİSAYAR hesabına aittir; parolası uzun ve rastgeledir, kırılmaz.
# Dosya sunucularını dolaşan yedekleme ve izleme yazılımı bunlardan onlarca bilet alır.
_MACHINE_SERVICES: Final[frozenset[str]] = frozenset({
    "krbtgt", "kadmin", "host", "restrictedkrbhost", "cifs", "ldap", "gc", "dns", "rpcss", "wsman", "termsrv",
})


@dataclass(frozen=True, slots=True)
class _Ticket:
    """KDC'nin verdiği RC4 ile şifreli yanıt."""

    epoch_time: float
    server: str
    account: str  # Kerberoasting'de servis, AS-REP roasting'de kullanıcı


type _ByClient = dict[str, list[_Ticket]]


def _is_user_service(service: str) -> bool:
    """Bileti bir KULLANICI hesabının parolasıyla şifrelenmiş olabilecek servis mi?"""
    return bool(service) and not service.endswith("$") and service.partition("/")[0] not in _MACHINE_SERVICES


def _collect(packets: list[PacketInfo]) -> tuple[_ByClient, _ByClient]:
    """(istemci -> RC4 servis biletleri, istemci -> ön kimliksiz verilen RC4 oturum yanıtları).

    İsteğe değil YANITA bakılır: RC4 istemek zararsızdır, sunucunun RC4 bilet vermesi
    kırılacak malzemeyi saldırgana ulaştırır.
    """
    messages = [
        packet for packet in packets
        if isinstance(packet.app, KerberosMessage) and packet.epoch_time > 0 and packet.src_ip and packet.dst_ip
    ]
    messages.sort(key=lambda packet: packet.epoch_time)
    services: _ByClient = defaultdict(list)
    users: _ByClient = defaultdict(list)
    without_preauth: set[tuple[str, int | None, str]] = set()
    for packet in messages:
        message = packet.app
        if message.message_type == "AS-REQ" and packet.dst_port == _KERBEROS_PORT:
            key = (packet.src_ip, packet.src_port, packet.dst_ip)
            # Bilinmeyen (None) ön kimlik suçlanmaz; aynı bağlantıdaki son istek geçerlidir.
            if message.has_preauth is False:
                without_preauth.add(key)
            else:
                without_preauth.discard(key)
        elif packet.src_port == _KERBEROS_PORT and message.message_type == "TGS-REP":
            service = message.service_name.lower()
            if message.ticket_etype in _RC4_TYPES and _is_user_service(service):
                services[packet.dst_ip].append(_Ticket(packet.epoch_time, packet.src_ip, service))
        elif packet.src_port == _KERBEROS_PORT and message.message_type == "AS-REP":
            user = message.client_name.lower()
            if (
                message.reply_etype in _RC4_TYPES and user and not user.endswith("$")
                and (packet.dst_ip, packet.dst_port, packet.src_ip) in without_preauth
            ):
                users[packet.dst_ip].append(_Ticket(packet.epoch_time, packet.src_ip, user))
    return services, users


def _in_windows(tickets: list[_Ticket], threshold: int) -> list[_Ticket]:
    """Eşiği aşan bütün pencerelerdeki biletler; süren toplama tek bulguda birleşir."""
    matched: list[_Ticket] = []
    for left, right, _ in slide_distinct_windows(
        tickets, config.KERBEROAST_TIME_WINDOW_SECONDS, threshold, lambda ticket: ticket.account
    ):
        matched.extend(tickets[left:right])
    return matched


def _build_finding(client: str, tickets: list[_Ticket], is_service: bool) -> ThreatFinding:
    accounts = sorted({ticket.account for ticket in tickets})
    servers = sorted({ticket.server for ticket in tickets})
    if is_service:
        title = "Kerberoasting Şüphesi"
        detail = (
            f"{len(accounts)} farklı servis için zayıf (RC4) şifreli bilet aldı. Saldırgan bu biletlerden servis "
            "hesaplarının parolasını çevrimdışı kırabilir. AES desteklemeyen eski sunucular ve birçok servisi "
            "dolaşan izleme yazılımı da aynı izi bırakır."
        )
    else:
        title = "AS-REP Roasting Şüphesi"
        detail = (
            f"{len(accounts)} farklı kullanıcı adına, parola kanıtlamadan RC4 şifreli oturum yanıtı aldı. Bu "
            "yanıtlardan kullanıcı parolası çevrimdışı kırılabilir. Bu hesaplarda ön kimlik doğrulama kapalıdır; "
            "eski uygulamalar için bilerek kapatılmış olabilir."
        )
    return ThreatFinding(
        rule_id="SEC-KERBEROAST-001",
        title=title,
        severity=ThreatSeverity.MEDIUM,
        description=f"{client} adresi {detail}",
        evidence={
            "distinct_account_count": len(accounts),
            "weak_ticket_count": len(tickets),
            "sampled_accounts": accounts[:_SAMPLE_SIZE],
            "sampled_hosts": servers[:_SAMPLE_SIZE],
            "time_window_seconds": config.KERBEROAST_TIME_WINDOW_SECONDS,
            "first_seen_epoch": tickets[0].epoch_time,
            "last_seen_epoch": tickets[-1].epoch_time,
        },
        source=client,
        destination=servers[0] if len(servers) == 1 else None,
        timestamp=tickets[0].epoch_time,
    )


def detect_kerberoasting(ctx: DetectionContext) -> list[ThreatFinding]:
    """Kısa sürede çok sayıda farklı hesap için RC4 şifreli bilet toplayan istemciyi bulur.

    Tek RC4 bileti eski bir sunucunun olağan sonucudur; ayırt eden, kısa sürede FARKLI
    hesapların çokluğudur. Yine de kesin değildir ve önem bu yüzden MEDIUM'dur.
    """
    logger.info("Kerberoasting kuralı çalıştırılıyor...")
    services, users = _collect(ctx.app_packets)
    findings: list[ThreatFinding] = []
    for collected, threshold, is_service in (
        (services, config.KERBEROAST_SERVICE_THRESHOLD, True),
        (users, config.ASREP_ROAST_USER_THRESHOLD, False),
    ):
        for client, tickets in collected.items():
            if matched := _in_windows(tickets, threshold):
                findings.append(_build_finding(client, matched, is_service))

    logger.info("Kerberoasting kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
