# modules/rules/web_logins.py
"""Web girişinde yoğun parola denemesi: SEC-WEB-LOGIN-001."""
import logging
import re
from collections import defaultdict
from collections.abc import Iterator
from typing import Final
from urllib.parse import unquote

import config
from modules.app_layer.evidence_masking import mask_path
from modules.app_layer.http import HttpMessage
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.http_common import HttpExchange, has_password_field, media_type, status_summary, url_path

logger = logging.getLogger(__name__)

# `has_credentials` token ve api_key alanlarında da doğrudur; her istekte CSRF token'ı
# gönderen sıradan bir uygulama parola deniyor sanılmasın diye alan ADINA bakılır.
# Giriş denemesine resim ya da video dönmez: parolasını her karede adreste gönderen
# güvenlik kamerası görüntüleyicisi böyle ayrılır.
_MEDIA_PREFIXES: Final[tuple[str, ...]] = ("image/", "video/", "audio/", "multipart/x-mixed-replace")
_REJECTED: Final[int] = 401
# WordPress'te parola denemenin yaygın yolu; parola adsız bir <value> içindedir. Uygulamalar bu
# yöntemi oturum başına bir kez çağırır.
_XMLRPC_LOGIN: Final = re.compile(r"<methodName>\s*wp\.get(?:UsersBlogs|Profile)\b")
_LOGIN_PAGE: Final = re.compile(r".*?/[^/]*(?:login|logon|signin|sign-in|giris)[^/]*")


def _page_key(path: str) -> str:
    """`/Login`, `//l%6fgin` ve `/login/17` aynı sayfadır; yolu her istekte değiştirmek denemeyi gizlemesin.

    Yalnız adı giriş olan sayfada kısaltılır: `PUT /users/17` her seferinde başka bir kullanıcıdır.
    """
    path = re.sub(r"/{2,}", "/", unquote(path)).lower()
    match = _LOGIN_PAGE.match(path)
    return match.group() if match else path


def _has_password_field(request: HttpMessage) -> bool:
    if _XMLRPC_LOGIN.search(request.body_start):
        return True
    return request.has_credentials and any(
        has_password_field(text) for text in (request.body_start, request.target or "")
    )


def _collect_attempts(ctx: DetectionContext) -> dict[tuple[str, str, int, str], list[HttpExchange]]:
    """(istemci, sunucu, port, yol) -> parola denemesi olabilecek istekler."""
    attempts: dict[tuple[str, str, int, str], list[HttpExchange]] = defaultdict(list)
    # Bağlantı başına, sonucu henüz kesinleşmemiş son 401.
    rejected: dict[tuple[str, int, str, int], HttpExchange] = {}

    def add(exchange: HttpExchange) -> None:
        path = _page_key(url_path(exchange.request.target))
        attempts[exchange.client_ip, exchange.server_ip, exchange.server_port, path].append(exchange)

    for exchange in ctx.http_exchanges:
        request, response = exchange.request, exchange.response
        if request is None or not (request.has_credentials or _XMLRPC_LOGIN.search(request.body_start)):
            continue
        if _has_password_field(request):
            # Form girişinde ret de 200 ya da 302 döner; koda bakılarak elenemez.
            if response is None or not media_type(response).startswith(_MEDIA_PREFIXES):
                add(exchange)
            continue
        if response is None:
            continue
        # Authorization başlığı her istekte yinelenir; yalnız REDDEDİLENİ denemedir.
        # NTLM'de başarılı girişin ilk adımı da 401 alır: aynı bağlantıda hemen ardından
        # kabul gelirse o 401 ret değil, el sıkışmanın parçasıdır.
        connection = (exchange.client_ip, exchange.client_port, exchange.server_ip, exchange.server_port)
        previous = rejected.pop(connection, None)
        if response.status == _REJECTED:
            rejected[connection] = exchange
            if previous is not None:
                add(previous)
    for exchange in rejected.values():
        add(exchange)
    for exchanges in attempts.values():
        exchanges.sort(key=lambda exchange: exchange.epoch_time)
    return attempts


def _find_bursts(attempts: list[HttpExchange], window: int, threshold: int) -> Iterator[list[HttpExchange]]:
    """Eşiği aşan dönemler. Süren deneme, bir pencere boyunca ara verilene kadar tek dönemdir."""
    left = right = 0
    while right < len(attempts):
        while attempts[right].epoch_time - attempts[left].epoch_time >= window:
            left += 1
        right += 1
        if right - left >= threshold:
            while right < len(attempts) and attempts[right].epoch_time - attempts[right - 1].epoch_time < window:
                right += 1
            yield attempts[left:right]
            left = right


def detect_web_logins(ctx: DetectionContext) -> list[ThreatFinding]:
    """Aynı web adresine kısa sürede tekrarlanan parolalı istekleri bulur.

    Denemenin tuttuğu iddia edilmez: form girişinde başarı ve başarısızlık çoğu zaman
    aynı kodla döner. Eski parolayla eşitlemeyi sürdüren bir uygulama da aynı izi
    bırakır; önem bu yüzden MEDIUM'dur.
    """
    logger.info("Web parola denemesi kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.WEB_LOGIN_TIME_WINDOW_SECONDS

    for (client_ip, server_ip, server_port, _page), attempts in _collect_attempts(ctx).items():
        path = url_path(attempts[0].request.target)
        for burst in _find_bursts(attempts, time_window, config.WEB_LOGIN_ATTEMPT_THRESHOLD):
            findings.append(
                ThreatFinding(
                    rule_id="SEC-WEB-LOGIN-001",
                    title="Web Girişinde Parola Denemesi Şüphesi",
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"{client_ip}, {server_ip} adresindeki web sunucusunun (port {server_port}) aynı sayfasına "
                        f"{len(burst)} kez parola içeren istek gönderdi. Parola denemesi olabilir; eski parolayla "
                        "bağlanmayı sürdüren bir uygulama da aynı izi bırakır. Denemelerin tutup tutmadığı bu "
                        "kayıttan söylenemez."
                    ),
                    evidence={
                        "attempt_count": len(burst),
                        "target_port": server_port,
                        "login_path": mask_path(path)[:120],
                        "time_window_seconds": time_window,
                        "status_codes": status_summary(
                            exchange.response.status if exchange.response else None for exchange in burst
                        ),
                        "first_seen_epoch": burst[0].epoch_time,
                        "last_seen_epoch": burst[-1].epoch_time,
                    },
                    source=client_ip,
                    destination=server_ip,
                    timestamp=burst[0].epoch_time,
                )
            )

    logger.info("Web parola denemesi kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
