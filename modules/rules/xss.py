# modules/rules/xss.py
"""Siteler arası betik çalıştırma (XSS) denemesi kuralı: SEC-XSS-001."""
import logging
import re
from typing import Final

from modules.models import ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.web_requests import (
    BODY,
    HEADER,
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
# Tırnaktan sonra araya giren öznitelikler (`" autofocus onfocus=`) sınırlı sayıdadır.
_ATTRIBUTE_ESCAPE: Final[str] = r"""["'][\s/]*+(?:[\w-]{1,20}+(?:=[\w-]{0,20}+)?+\s++){0,4}on[a-z]{4,24}\s*+="""
_HINT: Final = re.compile(r"<[a-z]|javascript:|" + _ATTRIBUTE_ESCAPE, _FLAGS)
_PATTERNS: Final = (
    ("script etiketi", re.compile(r"<script(?=[\s>/])", _FLAGS)),
    ("Olay özniteliği", re.compile(r"""<[a-z][^<>]{0,256}?[\s/"']on[a-z]{3,24}\s*+=""", _FLAGS)),
    # `javascript:void(0)` sıradan sayfalarda boş bağlantı olarak kullanılır.
    ("javascript: adresi", re.compile(
        r"""(?:\A\s*+|\b(?:href|src|action|formaction|data)\s*+=\s*+["']?+\s*+)"""
        r"""javascript:(?!\s*+(?:void\b|;|\Z))""", _FLAGS)),
    ("Öznitelikten kaçış", re.compile(_ATTRIBUTE_ESCAPE, _FLAGS)),
)
# Deneme yapanların kodu: kutu açma, çerez okuma, gizlenmiş kodu çözme. `document.write`
# bilerek yok, reklam etiketleri onu adres parametresinde taşır.
_PAYLOAD: Final = re.compile(
    r"\b(?:alert|prompt|confirm|eval)\s*+[(`]|\bdocument\s*+\.\s*+(?:cookie|domain)\b"
    r"|\bstring\.fromcharcode\b|\batob\s*+\(|\blocalstorage\b", _FLAGS,
)
# Etiketten önce açık bir özniteliği ya da etiketi kapatma: `">` , `'/>`
_TAG_ESCAPE: Final = re.compile(r"""["'][\s/]*+>""")


def _inspect_value(request: WebRequest, value: RequestValue) -> WebHit | None:
    text = value.text
    if _HINT.search(text) is None:
        return None
    for technique, pattern in _PATTERNS:
        match = pattern.search(text)
        if match is None:
            continue
        position = match.start()
        runs_code = _PAYLOAD.search(text, position) is not None
        # İçerik yönetim sistemine yapıştırılan HTML gövdede betik de taşır (harita,
        # istatistik kodu); gövdede deneme kodu aranmadan hüküm verilmez.
        if value.location == BODY and not runs_code:
            continue
        escapes = technique != "Öznitelikten kaçış" and _TAG_ESCAPE.search(text, 0, position) is not None
        weak = not (runs_code or escapes) or is_prose(text, position)
        return make_hit(request, value, position, technique, weak=weak)
    return None


def _inspect(request: WebRequest) -> WebHit | None:
    weak = None
    for value in request.values:
        # Tarayıcı kimliği sayfaya yansımaz; yönetim panelindeki kalıcı XSS kapsam dışı.
        if value.location in (USER_AGENT, HEADER) or (hit := _inspect_value(request, value)) is None:
            continue
        if not hit.weak:
            return hit
        weak = weak or hit
    return weak


def detect_xss(ctx: DetectionContext) -> list[ThreatFinding]:
    """Şifresiz HTTP isteğinde tarayıcıda çalışacak betik taşıyan değerleri bulur.

    Yanıt gövdesi saklanmadığı için betiğin sayfaya YANSIYIP yansımadığı bilinemez.
    Yansıtmalı XSS'te isteği gönderen, hazırlanmış bağlantıya tıklayan KURBAN da
    olabilir; metin kaynağı saldırgan ilan etmez ve önem MEDIUM'u aşmaz.
    """
    logger.info("XSS kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    for (src_ip, dst_ip), hits in group_hits(ctx.web_requests, _inspect).items():
        strong = [hit for hit in hits if not hit.weak]
        shown = strong or hits
        evidence = hit_evidence(shown)
        if strong:
            note = (
                f"Bunların {evidence['success_status_count']} tanesine 2xx yanıtı döndü; betiğin sayfaya yansıyıp "
                "yansımadığı bu kayıttan anlaşılamaz. İstekleri gönderen saldırgan, yetkili bir tarama ya da "
                "hazırlanmış bir bağlantıya tıklayan kurban olabilir."
            )
        else:
            note = "Deneme kodu görülmedi ya da iz uzun bir metnin içinde; HTML taşıyan meşru bir istek olabilir."
        reached = strong and evidence["success_status_count"]
        findings.append(
            ThreatFinding(
                rule_id="SEC-XSS-001",
                title="Siteler Arası Betik (XSS) Denemesi",
                severity=ThreatSeverity.MEDIUM if reached else ThreatSeverity.LOW,
                description=(
                    f"{src_ip} adresinden {dst_ip} adresindeki web sunucusuna betik taşıyan {len(shown)} istek "
                    f"gönderildi. {note}"
                ),
                evidence=evidence,
                source=src_ip,
                destination=dst_ip,
                timestamp=shown[0].request.epoch_time,
            )
        )

    logger.info("XSS kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
