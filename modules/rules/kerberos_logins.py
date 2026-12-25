# modules/rules/kerberos_logins.py
"""Kerberos parola denemesi kuralı: SEC-KERBEROS-BRUTE-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Final

import config
from modules.app_layer.kerberos import KerberosMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_count_windows, slide_distinct_windows

logger = logging.getLogger(__name__)

_KERBEROS_PORT: Final[int] = 88
_SAMPLE_SIZE: Final[int] = 10

# 25 (ön kimlik gerekli) bilerek yoktur: her olağan oturum açmanın ilk yanıtı odur.
_UNKNOWN_USER, _LOCKED, _WRONG_PASSWORD = 6, 18, 24


@dataclass(frozen=True, slots=True)
class _Attempt:
    """Etki alanı sunucusunun bir kullanıcı için verdiği yanıt."""

    epoch_time: float
    server: str
    user: str
    code: int


type _ByClient = dict[str, list[_Attempt]]


def _collect(packets: list[PacketInfo]) -> tuple[_ByClient, dict[tuple[str, str], float]]:
    """(istemci -> başarısız denemeler, (istemci, kullanıcı) -> son başarılı oturum açma).

    Windows hata yanıtına kullanıcı adını çoğu kez yazmaz; ad aynı bağlantıdaki son
    istekten alınır. Adı hiç bilinmeyen hata sayılmaz: NAT arkasındaki farklı
    kullanıcıların yanlış parolaları tek hesaba yapılan deneme gibi görünürdü.
    """
    messages = [
        packet for packet in packets
        if isinstance(packet.app, KerberosMessage) and packet.epoch_time > 0 and packet.src_ip and packet.dst_ip
    ]
    messages.sort(key=lambda packet: packet.epoch_time)
    failures: _ByClient = defaultdict(list)
    successes: dict[tuple[str, str], float] = {}
    asked: dict[tuple[str, int | None, str], str] = {}
    guessed: set[tuple[str, str]] = set()  # en az bir kez yanlış parola girilmiş hesaplar
    for packet in messages:
        message = packet.app
        if message.message_type == "AS-REQ" and packet.dst_port == _KERBEROS_PORT:
            asked[packet.src_ip, packet.src_port, packet.dst_ip] = message.client_name.lower()
            continue
        if packet.src_port != _KERBEROS_PORT or message.message_type not in ("AS-REP", "KRB-ERROR"):
            continue
        client = packet.dst_ip
        user = message.client_name.lower() or asked.get((client, packet.dst_port, packet.src_ip), "")
        if not user:
            continue
        if message.message_type == "AS-REP":
            successes[client, user] = packet.epoch_time
            continue
        code = message.error_code
        if code == _WRONG_PASSWORD:
            guessed.add((client, user))
        # Deneme hesabı kilitleyince yanıt 18'e döner; yalnız kapalı hesapla açılmaya çalışan
        # eski bir servis ise hiç 24 almaz ve sayılmaz.
        if code in (_WRONG_PASSWORD, _UNKNOWN_USER) or (code == _LOCKED and (client, user) in guessed):
            failures[client].append(_Attempt(packet.epoch_time, packet.src_ip, user, code))
    return failures, successes


def _find_spray(attempts: list[_Attempt]) -> list[_Attempt]:
    """Çok sayıda farklı kullanıcının denendiği pencerelerdeki bütün denemeler."""
    matched: list[_Attempt] = []
    for left, right, _ in slide_distinct_windows(
        attempts, config.KERBEROS_LOGIN_TIME_WINDOW_SECONDS, config.KERBEROS_SPRAY_USER_THRESHOLD, lambda a: a.user
    ):
        matched.extend(attempts[left:right])
    return matched


def _find_brute(attempts: list[_Attempt]) -> list[_Attempt]:
    """Tek kullanıcıya eşikten çok yanlış parola girilen pencerelerdeki denemeler."""
    users: dict[str, list[_Attempt]] = defaultdict(list)
    for attempt in attempts:
        if attempt.code != _UNKNOWN_USER:
            users[attempt.user].append(attempt)
    matched: list[_Attempt] = []
    for found in users.values():
        for left, right in slide_count_windows(
            found, config.KERBEROS_LOGIN_TIME_WINDOW_SECONDS, config.KERBEROS_BRUTE_ATTEMPT_THRESHOLD
        ):
            matched.extend(found[left:right])
    matched.sort(key=lambda attempt: attempt.epoch_time)
    return matched


def _build_finding(
    client: str, matched: list[_Attempt], is_spray: bool, successes: dict[tuple[str, str], float]
) -> ThreatFinding:
    users = {attempt.user for attempt in matched}
    servers = sorted({attempt.server for attempt in matched})
    first_failure: dict[str, float] = {}
    for attempt in matched:
        first_failure.setdefault(attempt.user, attempt.epoch_time)
    opened = sorted(user for user in users if successes.get((client, user), 0.0) > first_failure[user])
    if is_spray:
        detail = (
            f"{len(users)} farklı kullanıcı adıyla başarısız oturum açma denedi. Parola püskürtme ya da kullanıcı "
            "adı arama olabilir; birçok kişinin oturum açtığı bir terminal, VPN ya da NAT adresi de aynı izi bırakır."
        )
    else:
        detail = (
            f"{len(users)} hesaba toplam {len(matched)} kez yanlış parola girdi. Parola denemesi olabilir; "
            "parolası değişmiş bir hesapla çalışan eski bir servis ya da kayıtlı parola da aynı izi bırakır."
        )
    if opened:
        detail += f" Denenen hesaplardan {len(opened)} tanesiyle sonradan oturum açıldı; öncelikle bunlar incelenmeli."
    return ThreatFinding(
        rule_id="SEC-KERBEROS-BRUTE-001",
        title="Kerberos Parola Püskürtme Şüphesi" if is_spray else "Kerberos Parola Denemesi Şüphesi",
        severity=ThreatSeverity.MEDIUM,
        description=f"{client} adresi {detail}",
        evidence={
            "distinct_user_count": len(users),
            "failed_attempt_count": len(matched),
            "unknown_user_count": len({attempt.user for attempt in matched if attempt.code == _UNKNOWN_USER}),
            "sampled_users": sorted(users)[:_SAMPLE_SIZE],
            "later_success_users": opened[:_SAMPLE_SIZE],
            "sampled_hosts": servers[:_SAMPLE_SIZE],
            "time_window_seconds": config.KERBEROS_LOGIN_TIME_WINDOW_SECONDS,
            "first_seen_epoch": matched[0].epoch_time,
            "last_seen_epoch": matched[-1].epoch_time,
        },
        source=client,
        destination=servers[0] if len(servers) == 1 else None,
        timestamp=matched[0].epoch_time,
    )


def detect_kerberos_bruteforce(ctx: DetectionContext) -> list[ThreatFinding]:
    """Etki alanı sunucusunun hata yanıtlarından parola denemesi ve püskürtmeyi bulur.

    SEC-LOGIN-BURST-001'den FARKI: o kural bağlantı sayar ve sonucu bilemez. Kerberos
    hata kodu açık metindir, parolanın yanlış olduğu kesin bilinir. Kimin yanlış
    girdiği yine bilinemez; bu yüzden önem MEDIUM'dur.
    """
    logger.info("Kerberos parola denemesi kuralı çalıştırılıyor...")
    failures, successes = _collect(ctx.app_packets)
    findings: list[ThreatFinding] = []
    for client, attempts in failures.items():
        spray = _find_spray(attempts)
        if spray:
            findings.append(_build_finding(client, spray, True, successes))
        # Püskürtmede yazılan denemeler ikinci kez sayılmaz; kalan ayrı bir olay olabilir.
        reported = set(spray)
        brute = _find_brute([attempt for attempt in attempts if attempt not in reported])
        if brute:
            findings.append(_build_finding(client, brute, False, successes))

    logger.info("Kerberos parola denemesi kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
