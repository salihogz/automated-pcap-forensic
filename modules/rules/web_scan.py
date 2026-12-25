# modules/rules/web_scan.py
"""Web sunucusunda gizli sayfa/dizin taraması: SEC-WEB-SCAN-001."""
import logging
from collections import Counter, defaultdict
from collections.abc import Iterator
from typing import Final

import config
from modules.app_layer.evidence_masking import mask_path
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.http_common import HttpExchange, status_summary, url_path

logger = logging.getLogger(__name__)

# Sunucunun "yok" (404, 410) ve "yasak" (403) yanıtları. 401 yoktur: parola isteyen bir
# sitede her sayfanın ilk isteği 401 alır.
_MISSING_STATUSES: Final[frozenset[int]] = frozenset({403, 404, 410})

type Probe = tuple[float, str, HttpExchange]


def _is_missing(probe: Probe) -> bool:
    return probe[2].response.status in _MISSING_STATUSES


def _find_scans(probes: list[Probe], window: int, threshold: int, min_ratio: float) -> Iterator[list[Probe]]:
    """Eşiği ve oranı birlikte sağlayan dönemler; süren tarama tek dönemdir.

    `slide_distinct_windows` kullanılmaz: pencereyi oran koşulundan ÖNCE verip atlar,
    oranı tutmayan kalabalık bir pencere hemen arkasındaki taramayı gizlerdi.
    """
    missing: Counter[str] = Counter()
    paths: Counter[str] = Counter()
    left = right = 0
    while right < len(probes):
        while left < right and probes[right][0] - probes[left][0] >= window:
            for counter in (paths, missing) if _is_missing(probes[left]) else (paths,):
                counter[probes[left][1]] -= 1
                if not counter[probes[left][1]]:
                    del counter[probes[left][1]]
            left += 1
        paths[probes[right][1]] += 1
        if _is_missing(probes[right]):
            missing[probes[right][1]] += 1
        right += 1
        if len(missing) < threshold or len(missing) < min_ratio * len(paths):
            continue

        # Dakikalarca süren tarama pencere sayısı kadar bulgu üretmesin: son ıskadan
        # sonra bir pencere boyunca yeni ıska gelmeyene kadar aynı olaydır.
        end = position = right
        while position < len(probes) and probes[position][0] - probes[end - 1][0] < window:
            position += 1
            if _is_missing(probes[position - 1]):
                end = position
        # Taramadan önceki sıradan gezinme olayın başlangıcı sayılmasın.
        while not _is_missing(probes[left]):
            left += 1
        yield probes[left:end]
        left = right = end
        paths.clear()
        missing.clear()


def _find_unpaired_scans(
    events: list[tuple[float, HttpExchange]], window: int, threshold: int, min_ratio: float
) -> Iterator[tuple[list[HttpExchange], int]]:
    """Yanıtları isteklere bağlanamayan taramalar: (olaylar, en az kaç farklı adres yok yanıtı aldı).

    Yanıtın hangi isteğe ait olduğu bilinmese de sayılar yeter: 60 farklı adrese karşılık en çok
    5 istek bulunduysa en az 55 adres yoktur. Eşlemeyi bilerek bozan tarama böyle görünür kalır.
    """
    paths: Counter[str] = Counter()
    asked = missing = left = 0

    def count(exchange: HttpExchange, step: int) -> None:
        nonlocal asked, missing
        if exchange.request is not None:
            asked += step
            path = url_path(exchange.request.target)
            paths[path] += step
            if not paths[path]:
                del paths[path]
        if exchange.response is not None and exchange.response.status in _MISSING_STATUSES:
            missing += step

    right = 0
    while right < len(events):
        while events[right][0] - events[left][0] >= window:
            count(events[left][1], -1)
            left += 1
        count(events[right][1], 1)
        right += 1
        least = len(paths) - max(0, asked - missing)
        if least < threshold or least < min_ratio * len(paths):
            continue
        while right < len(events) and events[right][0] - events[right - 1][0] < window:
            count(events[right][1], 1)
            right += 1
        yield [exchange for _, exchange in events[left:right]], max(least, len(paths) - max(0, asked - missing))
        left = right
        paths.clear()
        asked = missing = 0


def _unpaired_finding(
    service: tuple[str, str, int], scan: list[HttpExchange], least: int, time_window: int
) -> ThreatFinding:
    client_ip, server_ip, server_port = service
    paths = list(dict.fromkeys(url_path(item.request.target) for item in scan if item.request is not None))
    return ThreatFinding(
        rule_id="SEC-WEB-SCAN-001",
        title="Web Dizin Taraması Tespiti",
        severity=ThreatSeverity.MEDIUM,
        description=(
            f"{client_ip}, {server_ip} adresindeki web sunucusunda (port {server_port}) {len(paths)} farklı adres "
            f"istedi; en az {least} tanesi yok ya da yasak yanıtı aldı. İstekler yanıt beklenmeden gönderildiği ya "
            "da kayıtta eksik olduğu için hangi adresin hangi yanıtı aldığı bilinmiyor. Gizli sayfa ve dizin arayan "
            "bir araç olabilir; yetkili zafiyet taraması da aynı izi bırakır."
        ),
        evidence={
            "distinct_path_count": len(paths),
            "missing_path_count": least,
            "request_count": sum(item.request is not None for item in scan),
            "target_port": server_port,
            "time_window_seconds": time_window,
            "status_codes": status_summary(item.response.status for item in scan if item.response is not None),
            "first_seen_epoch": scan[0].epoch_time,
            "last_seen_epoch": scan[-1].epoch_time,
            "sampled_paths": list(dict.fromkeys(mask_path(path)[:120] for path in paths[:10])),
        },
        source=client_ip,
        destination=server_ip,
        timestamp=scan[0].epoch_time,
    )


def detect_web_scan(ctx: DetectionContext) -> list[ThreatFinding]:
    """Bir web sunucusunda kısa sürede çok sayıda FARKLI ve var olmayan adres deneyen istemciyi bulur.

    Farklı yol sayılır, istek değil: eksik bir simgeyi sürekli isteyen sayfa tarama değildir.
    Oran aranır, çünkü büyük bir siteyi gezen arama motoru da onlarca ölü bağlantıya rastlar.

    Önem MEDIUM'dur: yetkili zafiyet taraması ve bozuk bağlantılı bir siteyi gezen robot
    aynı izi bırakır; taramanın bir şey bulduğu da bilinemez.
    """
    logger.info("Web dizin taraması kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.WEB_SCAN_TIME_WINDOW_SECONDS

    services: dict[tuple[str, str, int], list[Probe]] = defaultdict(list)
    every: dict[tuple[str, str, int], list[tuple[float, HttpExchange]]] = defaultdict(list)
    unpaired: Counter[tuple[str, str, int]] = Counter()
    for exchange in ctx.http_exchanges:
        service = (exchange.client_ip, exchange.server_ip, exchange.server_port)
        every[service].append((exchange.epoch_time, exchange))
        unpaired[service] += exchange.request is None
        # İsteği bilinmeyen 404'ün yolu, yanıtı bilinmeyen isteğin sonucu yoktur.
        if exchange.request is not None and exchange.response is not None:
            services[exchange.client_ip, exchange.server_ip, exchange.server_port].append(
                (exchange.epoch_time, url_path(exchange.request.target), exchange)
            )

    for (client_ip, server_ip, server_port), probes in services.items():
        for scan in _find_scans(
            probes, time_window, config.WEB_SCAN_PATH_THRESHOLD, config.WEB_SCAN_MIN_MISSING_RATIO
        ):
            # Sıra korunur: ilk denenen adlar kullanılan kelime listesini ele verir.
            missing = list(dict.fromkeys(path for _, path, _ in filter(_is_missing, scan)))
            paths = {path for _, path, _ in scan}
            findings.append(
                ThreatFinding(
                    rule_id="SEC-WEB-SCAN-001",
                    title="Web Dizin Taraması Tespiti",
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"{client_ip}, {server_ip} adresindeki web sunucusunda (port {server_port}) {len(paths)} "
                        f"farklı adres istedi; {len(missing)} tanesi yok ya da yasak yanıtı aldı. Gizli sayfa ve "
                        "dizin arayan bir araç olabilir; yetkili zafiyet taraması ya da bozuk bağlantıları gezen "
                        "bir robot da aynı izi bırakır."
                    ),
                    evidence={
                        "distinct_path_count": len(paths),
                        "missing_path_count": len(missing),
                        "request_count": len(scan),
                        "target_port": server_port,
                        "time_window_seconds": time_window,
                        "status_codes": status_summary(exchange.response.status for _, _, exchange in scan),
                        "first_seen_epoch": scan[0][0],
                        "last_seen_epoch": scan[-1][0],
                        "sampled_paths": list(dict.fromkeys(mask_path(path)[:120] for path in missing[:10])),
                    },
                    source=client_ip,
                    destination=server_ip,
                    timestamp=scan[0][0],
                )
            )

    reported = {(finding.source, finding.destination, finding.evidence["target_port"]) for finding in findings}
    for service, events in every.items():
        if service not in reported and unpaired[service]:
            findings += (
                _unpaired_finding(service, scan, least, time_window)
                for scan, least in _find_unpaired_scans(
                    events, time_window, config.WEB_SCAN_PATH_THRESHOLD, config.WEB_SCAN_MIN_MISSING_RATIO
                )
            )

    logger.info("Web dizin taraması kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
