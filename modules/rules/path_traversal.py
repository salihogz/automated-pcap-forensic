# modules/rules/path_traversal.py
"""Dizin atlama ve hassas dosya isteği kuralı: SEC-TRAVERSAL-001."""
import logging
import re
from collections import defaultdict
from typing import Final

import config
from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.connections import is_external_host
from modules.rules.context import DetectionContext
from modules.rules.web_requests import (
    BODY,
    HEADER,
    PATH,
    USER_AGENT,
    RequestValue,
    WebHit,
    WebRequest,
    group_hits,
    hit_evidence,
    is_prose,
    make_hit,
)

logger = logging.getLogger(__name__)

_FLAGS: Final = re.IGNORECASE
_PROBE: Final[str] = "Hassas dosya yoklaması"
_MAX_SOURCES: Final[int] = 10
# `....//` süzgeçten sonra `../` kalsın diye, `..;/` Tomcat arkasındaki vekili aşmak için yazılır.
_CLIMB: Final = re.compile(r"(?:\.{2,4};?[/\\]{1,3})++")
_DOTS: Final = re.compile(r"\.{2,4}")
_SENSITIVE: Final = re.compile(
    r"\betc[/\\]+(?:passwd|shadow|group|hosts|issue)\b|\bproc[/\\]+(?:self|version|\d+)\b|\b(?:win|boot)\.ini\b"
    r"|\bsystem32\b|\bweb-inf[/\\]|\.ssh[/\\]|\bid_rsa\b|\bwp-config\.php\b|\bvar[/\\]+log[/\\]"
    r"|\.htpasswd\b|\.env\b", _FLAGS,
)
# Eski sunucular `/` ve `.` karakterinin geçersiz UTF-8 yazımını süzgeçten SONRA çözerdi.
# Yanındaki nokta/eğik çizgi şarttır: `%C0%AE` tek başına GBK kodlu bir Çince harftir.
_OVERLONG: Final = re.compile(
    r"(?:\.\.|(?:%(?:25)?c0%(?:25)?ae){2})(?:[/\\]|%(?:25)?c0%(?:25)?af|%(?:25)?c1%(?:25)?9c)", _FLAGS
)
_LOCAL_FILE: Final = re.compile(
    r"\A\s*+(?:file:/{2,3}|(?:php|expect|phar|zip)://|/+etc/+(?:passwd|shadow)\b|/+proc/+self/"
    r"|[a-z]:[/\\]+(?:windows|winnt|boot\.ini)\b)", _FLAGS,
)
_SEARCH_NAMES: Final[frozenset[str]] = frozenset({"q", "s", "query", "search", "keyword", "ara", "arama"})
_PROBED_PATH: Final = re.compile(
    r"/(?:\.(?:env(?:\.[\w-]{1,20})?|git/(?:config|head|index)|svn/(?:entries|wc\.db)|hg/hgrc|aws/credentials"
    r"|ssh/\w{1,20}|htpasswd|npmrc|git-credentials|docker/config\.json|bash_history)"
    r"|wp-config\.php[.~][\w.~-]{0,20}|(?:backup|dump|database|db)\.(?:sql|bak)(?:\.gz|\.zip)?"
    r"|etc/(?:passwd|shadow))\Z", _FLAGS,
)


def _inspect_value(request: WebRequest, value: RequestValue) -> WebHit | None:
    text = value.text
    # Hassas ad bir kez aranır: her tırmanış için sona kadar yeniden aramak 8 KB'lık tek adreste
    # 0,35 sn sürüyordu, uzunluğun karesiyle büyüyordu.
    last_sensitive = -1
    if _CLIMB.search(text) is not None:
        for match in _SENSITIVE.finditer(text):
            last_sensitive = match.start()
    for climb in _CLIMB.finditer(text):
        position = climb.start()
        if position <= last_sensitive:
            return make_hit(
                request, value, position, "Dizin atlamayla hassas dosya", weak=is_prose(text, position)
            )
        # Kaynak kodu taşıyan gövdede `../../../` sıradan bir içe aktarma yoludur.
        if value.location != BODY and len(_DOTS.findall(climb.group())) >= config.TRAVERSAL_MIN_DEPTH:
            return make_hit(request, value, position, "Dizin atlama", weak=True)
    # Alan adı olmayan değer (JSON, düz gövde) dosya parametresi olduğunu göstermez.
    if value.name and (match := _LOCAL_FILE.match(text)) is not None:
        weak = value.name.lower() in _SEARCH_NAMES
        return make_hit(request, value, match.start(), "Yerel dosya okuma", weak=weak)
    return None


def _inspect(request: WebRequest) -> WebHit | None:
    """İstekteki en güçlü dosya okuma izi."""
    target = request.message.target or ""
    if "%" in target and (match := _OVERLONG.search(target)) is not None and "%" in match.group():
        return make_hit(request, RequestValue(PATH, "", target), match.start(), "Geçersiz UTF-8 ile dizin atlama")
    weak = None
    for value in request.values:
        if value.location in (USER_AGENT, HEADER):
            continue
        hit = _inspect_value(request, value)
        if hit is None and value.location == PATH and (match := _PROBED_PATH.search(value.text)) is not None:
            hit = make_hit(request, value, match.start(), _PROBE, weak=True)
        if hit is not None and not hit.weak:
            return hit
        weak = weak or hit
    return weak


def _select(hits: list[WebHit]) -> list[WebHit]:
    """Rapora girecek izler: güçlü iz varsa zayıflar, tek tük yoklamalar ise her zaman atılır."""
    probes = [hit for hit in hits if hit.technique == _PROBE]
    paths = {(hit.request.message.target or "").partition("?")[0].lower() for hit in probes}
    many = len(paths) >= config.SENSITIVE_PROBE_THRESHOLD
    has_strong = any(not hit.weak for hit in hits)
    return [
        hit for hit in hits
        # Reddedilmeyen tek yoklama bile önemlidir: `.env` parolaları taşır.
        if (hit.technique == _PROBE and (many or hit.request.accepted))
        or (hit.technique != _PROBE and (not hit.weak or not has_strong))
    ]


def _background_finding(hits: list[WebHit]) -> ThreatFinding:
    """Eşiğin altında kalan yoklamaların tek bulgusu.

    Üç gerçek web kaydında yalnız bir iki dosya soran 190 kaynak hiç yazılmıyordu. Her
    biri ayrı satır olsa rapor boğulur; hiç yazılmasa çok adrese bölünmüş tarama görünmez.
    """
    hits.sort(key=lambda hit: hit.request.epoch_time)
    sources = {hit.request.src_ip for hit in hits}
    targets = {hit.request.dst_ip for hit in hits}
    return ThreatFinding(
        rule_id="SEC-TRAVERSAL-001",
        title="Tek Tük Hassas Dosya Yoklamaları",
        severity=ThreatSeverity.INFO,
        description=(
            f"{len(sources)} kaynak, {len(targets)} web sunucusundan `.env` ya da `.git` gibi unutulmuş dosyaları "
            f"toplam {len(hits)} kez istedi. Hiçbir isteğe 2xx yanıtı görülmedi ve hiçbir kaynak tek başına "
            "tarama eşiğini geçmedi. İnternete açık sunucular bu yoklamaları sürekli alır."
        ),
        evidence=hit_evidence(hits) | {
            "distinct_source_count": len(sources),
            "sampled_sources": sorted(sources)[:_MAX_SOURCES],
        },
        source=next(iter(sources)) if len(sources) == 1 else "VARIOUS",
        destination=next(iter(targets)) if len(targets) == 1 else None,
        timestamp=hits[0].request.epoch_time,
    )


def _outbound_finding(hits: list[WebHit]) -> ThreatFinding:
    """Dışarıdaki sunucularda unutulmuş dosya arayan iç makine."""
    hits.sort(key=lambda hit: hit.request.epoch_time)
    targets = {hit.request.dst_ip for hit in hits}
    source = hits[0].request.src_ip
    return ThreatFinding(
        rule_id="SEC-TRAVERSAL-001",
        title="Dışarıya Hassas Dosya Taraması",
        severity=ThreatSeverity.MEDIUM,
        description=(
            f"{source} adresi {len(targets)} farklı web sunucusundan `.env` ya da `.git` gibi unutulmuş dosyaları "
            f"toplam {len(hits)} kez istedi. Makine ele geçirilip tarama için kullanılıyor olabilir; yetkili bir "
            "zafiyet taraması da aynı izi bırakır."
        ),
        evidence=hit_evidence(hits) | {
            "distinct_host_count": len(targets), "sampled_hosts": sorted(targets)[:_MAX_SOURCES],
        },
        source=source,
        destination=None,
        timestamp=hits[0].request.epoch_time,
    )


def _severity(hits: list[WebHit]) -> ThreatSeverity:
    if any(not hit.weak and hit.request.accepted for hit in hits):
        return ThreatSeverity.HIGH
    if any(not hit.weak or (hit.technique == _PROBE and hit.request.accepted) for hit in hits):
        return ThreatSeverity.MEDIUM
    return ThreatSeverity.LOW


def detect_path_traversal(ctx: DetectionContext) -> list[ThreatFinding]:
    """Web sunucusundan yayınlanmaması gereken dosyaları isteyen kaynakları bulur.

    Üç yol izlenir: `../` ile üst dizine çıkma, dosya parametresine yerel yol yazma ve
    unutulmuş dosyaları (`.env`, `.git/config`) yoklama. Dosyanın gerçekten verilip
    verilmediği yanıt gövdesinden anlaşılır, o da saklanmaz; metin bunu söyler.
    """
    logger.info("Dizin atlama kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    background: list[WebHit] = []

    for (src_ip, dst_ip), hits in group_hits(ctx.web_requests, _inspect).items():
        shown = _select(hits)
        if not shown:
            background += hits  # yalnız reddedilmiş, eşik altı yoklamalar kalır
            continue
        evidence = hit_evidence(shown)
        findings.append(
            ThreatFinding(
                rule_id="SEC-TRAVERSAL-001",
                title="Dizin Atlama / Hassas Dosya İsteği",
                severity=_severity(shown),
                description=(
                    f"{src_ip} adresi {dst_ip} adresindeki web sunucusundan yayınlanmaması gereken dosyalara "
                    f"yönelik {len(shown)} istek yaptı. Bunların {evidence['success_status_count']} tanesine 2xx "
                    "yanıtı döndü; her adrese 200 dönen siteler olduğu için bu, dosyanın verildiğini kanıtlamaz, "
                    "yanıtın içeriği incelenmeli. Yetkili bir zafiyet taraması da aynı izi bırakır."
                ),
                evidence=evidence,
                source=src_ip,
                destination=dst_ip,
                timestamp=shown[0].request.epoch_time,
            )
        )

    # Bir iç makinenin birçok dış sunucuyu yoklaması arka plan gürültüsü değildir: tarayan odur.
    by_source: dict[str, list[WebHit]] = defaultdict(list)
    for hit in background:
        by_source[hit.request.src_ip].append(hit)
    background = []
    for source, hits in sorted(by_source.items()):
        targets = {hit.request.dst_ip for hit in hits if is_external_host(hit.request.dst_ip)}
        if len(targets) >= config.SENSITIVE_PROBE_THRESHOLD and not is_external_host(source):
            findings.append(_outbound_finding(hits))
        else:
            background += hits

    if background:
        findings.append(_background_finding(background))
    logger.info("Dizin atlama kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
