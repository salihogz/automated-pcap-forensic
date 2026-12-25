"""
IP adreslerini VirusTotal, AbuseIPDB ve AlienVault OTX'e sorar, yanıtları ortak modele
(`NormalizedIOCResult`) çevirir.

Skor ve IP başına uzlaşı burada HESAPLANMAZ (bkz. intel_consensus.py, risk.py).

API anahtarları yalnız .env dosyasından okunur ve hiçbir koşulda loglanmaz. Bütün istekler
SSL doğrulamalıdır; kapatma seçeneği yoktur.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from time import monotonic
from typing import Any

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

import config
from modules.app_layer.http import escape_text

logger = logging.getLogger(__name__)

_CHUNK_BYTES = 16 * 1024

type IPAddressType = ipaddress.IPv4Address | ipaddress.IPv6Address


# ======================================================================
# CONSTANTS & ENUMS
# ======================================================================


class ProviderErrorCode(str, Enum):
    """Provider hataları için standartlaştırılmış hata kodları."""

    TIMEOUT = "TIMEOUT"
    CONNECTION_ERROR = "CONNECTION_ERROR"
    HTTP_ERROR = "HTTP_ERROR"
    RATE_LIMITED = "RATE_LIMITED"
    REQUEST_ERROR = "REQUEST_ERROR"
    PARSE_ERROR = "PARSE_ERROR"
    UNEXPECTED_STATUS = "UNEXPECTED_STATUS"
    UNKNOWN_ERROR = "UNKNOWN_ERROR"


# ======================================================================
# DATA MODEL
# ======================================================================


@dataclass(frozen=True, slots=True)
class NormalizedIOCResult:
    """Tüm Threat Intel provider'larının döndürdüğü ortak, normalize edilmiş sonuç.

    Bu dataclass ``ThreatFinding`` ile karıştırılmamalıdır; ThreatFinding
    yerel trafik analizinden üretilen tehdit bulgularını temsil ederken,
    bu sınıf dış kaynaklı IOC (Indicator of Compromise) zenginleştirme
    sonucunu temsil eder. ``raw_score`` provider'a özgü ham değeri olduğu
    gibi taşır (bkz. modül docstring'i).

    Attributes:
        source: Sonucu üreten provider adı (örn. "VirusTotal").
        ip: Sorgulanan IP adresi.
        is_malicious: Provider'ın kötü niyetli olarak işaretleyip
            işaretlemediği. Provider yorum yapamıyorsa (ör. "no data"),
            None olarak bırakılır; False, "temiz" anlamına gelmez.
        raw_score: Provider'a özgü, normalize edilmemiş ham skor.
        categories: Provider'ın döndürdüğü tehdit kategorisi/etiket listesi.
        last_seen: Provider'ın bu IOC'yi en son gördüğü zaman (varsa).
        queried_at: Bu sonucun servis tarafından üretildiği zaman (UTC).
        provider_error_code: Sorgu başarısız olduysa veya sonuç güvenilir
            şekilde ayrıştırılamadıysa hata kodu. Başarılı sonuçlarda None.
        provider_error_message: Sorgu başarısız olduysa veya sonuç güvenilir
            şekilde ayrıştırılamadıysa detaylı hata mesajı. Başarılı sonuçlarda None.
        confidence: Provider'ın kendi güven skoru (varsa), 0.0-1.0 aralığında.
    """

    source: str
    ip: str
    is_malicious: bool | None
    raw_score: float | int | None
    categories: tuple[str, ...]
    last_seen: datetime | None
    queried_at: datetime
    provider_error_code: ProviderErrorCode | None
    provider_error_message: str | None
    confidence: float | None


# ======================================================================
# PARSING HELPERS
# ======================================================================


def _utc_now() -> datetime:
    """Mevcut UTC datetime nesnesini döndürür."""
    return datetime.now(UTC)


def _safe_int(value: Any, default: int | None = None) -> int | None:
    """Değeri güvenli şekilde integer'a dönüştürür; başarısızlıkta default değer döner ve loglar."""
    if value is None:
        return default
    try:
        return int(value)
    except (ValueError, TypeError):
        logger.warning("Tam sayıya dönüştürülemeyen değer: %r", value)
        return default


def _parse_unix_timestamp(value: Any) -> datetime | None:
    """Unix timestamp değerini UTC datetime'a çevirir; başarısızlıkta None döner."""
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(float(value), tz=UTC)
    except (TypeError, ValueError, OSError):
        logger.warning("Unix timestamp ayrıştırılamadı: %r", value)
        return None


def _parse_iso8601(value: Any) -> datetime | None:
    """ISO 8601 formatındaki string değeri datetime'a çevirir; başarısızlıkta None döner."""
    if not value or not isinstance(value, str):
        return None
    try:
        normalized = value.replace("Z", "+00:00")
        moment = datetime.fromisoformat(normalized)
        # Raporlar saati "UTC" diye yazar; ofsetsiz değer sağlayıcıların belgelerine göre UTC'dir.
        return moment.astimezone(UTC) if moment.tzinfo else moment.replace(tzinfo=UTC)
    except (ValueError, OverflowError):
        logger.warning("ISO 8601 tarih ayrıştırılamadı: %r", value)
        return None


def _calculate_vt_confidence(stats: dict[str, Any]) -> float | None:
    """VirusTotal analiz istatistiklerinden güven skoru hesaplar."""
    if not stats:
        return None

    malicious_count = _safe_int(stats.get("malicious"), default=0) or 0
    suspicious_count = _safe_int(stats.get("suspicious"), default=0) or 0
    harmless_count = _safe_int(stats.get("harmless"), default=0) or 0
    undetected_count = _safe_int(stats.get("undetected"), default=0) or 0

    total_relevant_votes = malicious_count + suspicious_count + harmless_count + undetected_count
    if total_relevant_votes <= 0:
        return None

    return round((malicious_count + suspicious_count) / total_relevant_votes, 4)


def _extract_abuseipdb_categories(reports: list[Any]) -> tuple[str, ...]:
    """AbuseIPDB'nin ``reports[].categories`` alanındaki sayısal kategori
    kodlarını (bkz. ``config.ABUSEIPDB_CATEGORY_MAP``) insan tarafından
    okunabilir etiketlere çevirir.

    NOT: AbuseIPDB'nin standart (verbose olmayan) ``/check`` yanıtı
    ``reports`` listesini İÇERMEZ; bu yüzden istek ``verbose`` parametresiyle
    gönderilir (bkz. AbuseIPDBProvider.query). ``config.ABUSEIPDB_CATEGORY_MAP``
    tam olmayabilir; haritada bulunmayan bir kod, sessizce atlanmak yerine
    ``UNKNOWN_<id>`` olarak korunur (kanıt kaybı yaşanmaz).
    """
    category_ids: set[int] = set()
    for report in reports:
        if not isinstance(report, dict):
            continue
        for raw_id in report.get("categories") or []:
            cid = _safe_int(raw_id)
            if cid is not None:
                category_ids.add(cid)

    return tuple(
        config.ABUSEIPDB_CATEGORY_MAP.get(cid, f"UNKNOWN_{cid}")
        for cid in sorted(category_ids)
    )


def _safe_get_json_key(payload: Any, *keys: str) -> str | None:
    """Nested dict yapıları içerisinden sırasıyla verilen key dizisini arar ve string döndürür."""
    curr = payload
    for k in keys:
        if isinstance(curr, dict) and k in curr:
            curr = curr[k]
        else:
            return None
    return str(curr) if curr is not None else None


def _extract_error_detail(response: requests.Response) -> str:
    """4xx/5xx yanıtlarından JSON gövdesindeki hata mesajlarını/listelerini birleştirerek okur.

    Biçimler: VirusTotal `{"error": {"message"}}`, AbuseIPDB `{"errors": [{"detail"}]}`,
    OTX `{"detail"}` ya da `{"message"}`.
    """
    try:
        payload = response.json()
        if isinstance(payload, dict):
            if "errors" in payload and isinstance(payload["errors"], list):
                extracted = []
                for item in payload["errors"]:
                    if isinstance(item, dict):
                        extracted.append(str(item.get("detail") or item.get("message") or item))
                    elif item:
                        extracted.append(str(item))
                if extracted:
                    return " / ".join(extracted)

            err_detail = (
                _safe_get_json_key(payload, "error", "message")
                or _safe_get_json_key(payload, "error", "detail")
                or _safe_get_json_key(payload, "error")
                or _safe_get_json_key(payload, "message")
                or _safe_get_json_key(payload, "detail")
            )
            if err_detail:
                return err_detail
    except (ValueError, requests.exceptions.JSONDecodeError):
        pass

    return response.reason or f"HTTP {response.status_code}"


def _failed_result(
    source: str, ip: str, code: ProviderErrorCode, message: str, queried_at: datetime | None = None
) -> NormalizedIOCResult:
    """Sağlayıcıdan yanıt alınamadığını bildiren, hükümsüz (None) sonuç."""
    return NormalizedIOCResult(
        source=source,
        ip=ip,
        is_malicious=None,
        raw_score=None,
        categories=(),
        last_seen=None,
        queried_at=queried_at or _utc_now(),
        provider_error_code=code,
        provider_error_message=escape_text(message),
        confidence=None,
    )


# ======================================================================
# PROVIDER BASE
# ======================================================================


class ThreatIntelProvider(ABC):
    """Tüm Threat Intel provider'larının uyması gereken ortak sözleşme."""

    name: str = "Unknown"

    def __init__(self, session: requests.Session, api_key: str | None) -> None:
        self._session = session
        self._api_key = api_key

    def is_configured(self) -> bool:
        """API anahtarı tanımlı mı? Tanımlı değilse provider sorgulanmaz."""
        return bool(self._api_key)

    @abstractmethod
    def _request_for(self, ip: IPAddressType) -> tuple[str, dict[str, Any]]:
        """Sorgunun (adresi, başlık ve parametreleri)."""

    @abstractmethod
    def _read_payload(self, payload: Any) -> dict[str, Any]:
        """Yanıt gövdesinden sonucun sağlayıcıya özgü alanlarını okur; şema bozuksa ValueError."""

    def query(self, ip: str | IPAddressType) -> NormalizedIOCResult | None:
        """Verilen IP'yi provider'a sorgular ve normalize edilmiş sonucu döndürür."""
        queried_at = _utc_now()
        address = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
        url, options = self._request_for(address)
        response, code, message = self._execute_request("GET", url, **options)
        if response is None:
            return _failed_result(
                self.name, str(address), code or ProviderErrorCode.REQUEST_ERROR, message or "İstek başarısız oldu.",
                queried_at,
            )
        try:
            fields = self._read_payload(response.json())
            # Etiketleri topluluk yazar: tek bir geçersiz karakter bütün raporların yazılmasını engelliyordu.
            return NormalizedIOCResult(
                source=self.name,
                ip=str(address),
                queried_at=queried_at,
                provider_error_code=None,
                provider_error_message=None,
                **(fields | {"categories": tuple(map(escape_text, fields["categories"]))}),
            )
        except (ValueError, TypeError, requests.exceptions.JSONDecodeError) as exc:
            self._log_warning("Yanıt ayrıştırılamadı: %s", exc)
            return _failed_result(
                self.name, str(address), ProviderErrorCode.PARSE_ERROR, f"JSON parse error: {exc}", queried_at
            )

    def _log_warning(self, message: str, *args: Any) -> None:
        """Provider'a özel ortak loglama yardımcısı (Lazy formatting)."""
        logger.warning("[%s] " + message, self.name, *args)

    def _execute_request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> tuple[requests.Response | None, ProviderErrorCode | None, str | None]:
        """Ortak, güvenli HTTP çağrısı."""
        timeout = config.THREAT_INTEL_REQUEST_TIMEOUT_SECONDS
        try:
            response = self._session.request(
                method,
                url,
                timeout=timeout,
                verify=True,
                # API anahtarı özel bir başlıkta taşınır; requests yönlendirmede
                # yalnızca Authorization'ı siler, anahtar başka hosta sızardı.
                allow_redirects=False,
                **kwargs,
            )

            if response.ok and response.status_code < 300:
                return response, None, None

            error_msg = _extract_error_detail(response)
            formatted_msg = f"HTTP {response.status_code}: {error_msg}"
            self._log_warning("HTTP isteği başarısız oldu: %s", formatted_msg)
            code = (
                ProviderErrorCode.RATE_LIMITED
                if response.status_code == requests.codes.too_many_requests
                else ProviderErrorCode.HTTP_ERROR
            )
            return None, code, formatted_msg

        except requests.exceptions.Timeout:
            self._log_warning("İstek zaman aşımına uğradı.")
            return None, ProviderErrorCode.TIMEOUT, "Request timed out"
        except requests.exceptions.ConnectionError:
            self._log_warning("Bağlantı hatası oluştu.")
            return None, ProviderErrorCode.CONNECTION_ERROR, "Connection failed"
        except requests.exceptions.RequestException as exc:
            self._log_warning("Beklenmeyen istek hatası: %s", exc)
            return None, ProviderErrorCode.REQUEST_ERROR, f"Request exception: {exc}"


# ======================================================================
# CONCRETE PROVIDERS
# ======================================================================


class VirusTotalProvider(ThreatIntelProvider):
    """Sadece VirusTotal API'sini bilir (IP reputation, v3 endpoint)."""

    name: str = "VirusTotal"

    def _request_for(self, ip: IPAddressType) -> tuple[str, dict[str, Any]]:
        return f"{config.VIRUSTOTAL_BASE_URL}/ip_addresses/{ip}", {"headers": {"x-apikey": self._api_key or ""}}

    def _read_payload(self, payload: Any) -> dict[str, Any]:
        attributes = payload.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        malicious_count = _safe_int(stats.get("malicious"), default=0) or 0
        flagged_engines = [
            engine
            for engine, verdict in attributes.get("last_analysis_results", {}).items()
            if isinstance(verdict, dict) and verdict.get("category") == "malicious"
        ]
        confidence = _calculate_vt_confidence(stats)
        # Hiçbir motor oy vermemişse (hiç taranmamış IP) hüküm YOKTUR; 0
        # işaretleme "temiz" değil "veri yok" demektir.
        has_votes = confidence is not None
        return {
            # Eşik altındaki motor sayısı "zararlı" hükmü doğurmaz ama
            # raw_score'da korunur; rapor "temiz (ham skor: 2)" yazar.
            "is_malicious": malicious_count >= config.VIRUSTOTAL_MALICIOUS_ENGINE_THRESHOLD if has_votes else None,
            "raw_score": malicious_count if has_votes else None,
            "categories": tuple(sorted(flagged_engines)),
            "last_seen": _parse_unix_timestamp(attributes.get("last_analysis_date")),
            "confidence": confidence,
        }


class AbuseIPDBProvider(ThreatIntelProvider):
    """Sadece AbuseIPDB API'sini bilir (IP check endpoint)."""

    name: str = "AbuseIPDB"

    def _request_for(self, ip: IPAddressType) -> tuple[str, dict[str, Any]]:
        return f"{config.ABUSEIPDB_BASE_URL}/check", {
            "headers": {"Key": self._api_key or "", "Accept": "application/json"},
            "params": {
                "ipAddress": str(ip),
                "maxAgeInDays": config.ABUSEIPDB_MAX_AGE_DAYS,
                # "verbose" olmadan yanıt "reports" listesini içermez ve
                # kategori bilgisi (SSH, Brute-Force, Port Scan vb.) hiç
                # gelmez; değer önemsizdir, AbuseIPDB yalnızca anahtarın
                # varlığına bakar.
                "verbose": "true",
            },
        }

    def _read_payload(self, payload: Any) -> dict[str, Any]:
        data = payload.get("data", {})
        abuse_score = _safe_int(data.get("abuseConfidenceScore"))
        if abuse_score is None:
            # Eksik alanı 0 saymak, şeması bozuk bir yanıtı "temiz" hükmüne çevirirdi.
            raise ValueError("abuseConfidenceScore alanı yok")
        return {
            "is_malicious": abuse_score >= config.ABUSEIPDB_MALICIOUS_SCORE_THRESHOLD,
            "raw_score": abuse_score,
            "categories": _extract_abuseipdb_categories(data.get("reports") or []),
            "last_seen": _parse_iso8601(data.get("lastReportedAt")),
            "confidence": round(abuse_score / 100, 4) if 0 <= abuse_score <= 100 else None,
        }


class AlienVaultOTXProvider(ThreatIntelProvider):
    """Sadece AlienVault OTX API'sini bilir (IPv4/IPv6 general endpoint)."""

    name: str = "AlienVault OTX"

    def _request_for(self, ip: IPAddressType) -> tuple[str, dict[str, Any]]:
        url = f"{config.OTX_BASE_URL}/indicators/IPv{ip.version}/{ip}/general"
        return url, {"headers": {"X-OTX-API-KEY": self._api_key or ""}}

    def _read_payload(self, payload: Any) -> dict[str, Any]:
        pulse_info = payload.get("pulse_info") or {}
        pulse_count = _safe_int(pulse_info.get("count"))
        if pulse_count is None:
            raise ValueError("pulse_info.count alanı yok")

        tags: set[str] = set()
        latest_seen: datetime | None = None
        for pulse in pulse_info.get("pulses") or []:
            if isinstance(pulse, dict):
                tags.update(str(tag) for tag in pulse.get("tags", []))
                candidate = _parse_iso8601(pulse.get("modified") or pulse.get("created"))
                if candidate and (latest_seen is None or candidate > latest_seen):
                    latest_seen = candidate
        return {
            "is_malicious": pulse_count >= config.OTX_MALICIOUS_PULSE_THRESHOLD,
            "raw_score": pulse_count,
            "categories": tuple(sorted(tags)[: config.OTX_MAX_CATEGORY_COUNT]),
            "last_seen": latest_seen,
            "confidence": None,
        }


# ======================================================================
# SERVICE
# ======================================================================


class ThreatIntelService:
    """Provider'ları yönetir, IP'yi provider'lara gönderir, sonuçları toplar.

    Kota: yeniden denemeden sonra da 429 dönen sağlayıcı bu nesnenin ömrü
    boyunca bir daha sorgulanmaz. Dolmuş bir kotaya her IP için yeniden
    sormak yanıt getirmez, yalnızca IP başına bekleme süresi ekler.

    Eşzamanlılık: ``analysis.py`` bu servisin ``enrich()`` metodunu bir
    ``ThreadPoolExecutor`` içinden, IP başına bir görev olarak çağırır.
    Paylaşılan tek durum ``self._cache`` sözlüğüdür; CPython'da tekil dict
    okuma/yazma işlemleri atomiktir, dolayısıyla sözlük bozulmaz. Yarış
    durumunun tek olası sonucu, aynı IP eşzamanlı olarak iki kez istenirse
    sorgunun iki kez yapılmasıdır — bu bir kayıp değil, yalnızca kaçırılmış
    bir önbellek isabetidir. Kilit eklenmemesi bilinçlidir: kilit, tüm
    ağ isteklerini seri hale getirerek paralelliğin kendisini ortadan
    kaldırırdı.
    """

    def __init__(self, providers: list[ThreatIntelProvider]) -> None:
        if not providers:
            raise ValueError("ThreatIntelService en az bir provider gerektirir.")
        self._providers = providers
        self._cache: dict[str, list[NormalizedIOCResult]] = {}
        # Anahtarsız sağlayıcı uyarısı IP başına değil sağlayıcı başına bir kez basılır; yoksa 100
        # genel IP'li kayıtta 300 satır, zaman aşımı gibi gerçek uyarıları gizlerdi. Kilit gerekmez:
        # olası tek yarış sonucu aynı uyarının iki kez basılmasıdır.
        self._unconfigured_warned: set[str] = set()
        self._rate_limited: set[str] = set()

    @property
    def rate_limited_providers(self) -> tuple[str, ...]:
        """Kotası dolduğu için artık sorgulanmayan sağlayıcılar."""
        return tuple(sorted(self._rate_limited))

    def has_configured_provider(self) -> bool:
        """En az bir sağlayıcının API anahtarı var mı?"""
        return any(provider.is_configured() for provider in self._providers)

    def can_query(self) -> bool:
        """Kotası dolmamış, yapılandırılmış bir sağlayıcı kaldı mı?"""
        return any(
            provider.is_configured() and provider.name not in self._rate_limited
            for provider in self._providers
        )

    def enrich(self, ip: str) -> list[NormalizedIOCResult]:
        """Verilen IP'yi tüm yapılandırılmış provider'lara sorgular (Cache destekli)."""
        validated_ip = self._validate_ip(ip)
        ip_str = str(validated_ip)

        if ip_str in self._cache:
            logger.debug("Önbellekten döndürülüyor: %s", ip_str)
            return self._cache[ip_str]

        results: list[NormalizedIOCResult] = []

        for provider in self._providers:
            if not provider.is_configured():
                if provider.name not in self._unconfigured_warned:
                    self._unconfigured_warned.add(provider.name)
                    logger.warning(
                        "[%s] API anahtarı yapılandırılmamış, bu sağlayıcı tüm "
                        "sorgularda atlanacak.",
                        provider.name,
                    )
                continue

            if provider.name in self._rate_limited:
                # Satır atlanmaz: eksik sağlayıcı görünmezse kalanların "temiz"
                # demesi, tam bir uzlaşı gibi okunurdu.
                results.append(
                    _failed_result(
                        provider.name, ip_str, ProviderErrorCode.RATE_LIMITED,
                        "Sağlayıcı kotası doldu; bu IP sorulmadı.",
                    )
                )
                continue

            try:
                result = provider.query(validated_ip)
                if result is not None:
                    results.append(result)
                    if result.provider_error_code is ProviderErrorCode.RATE_LIMITED:
                        self._mark_rate_limited(provider.name)
            except Exception as exc:
                logger.exception(
                    "[%s] Provider sorgusu sırasında beklenmeyen hata oluştu.",
                    provider.name,
                )
                results.append(
                    _failed_result(
                        provider.name, ip_str, ProviderErrorCode.UNKNOWN_ERROR, f"Unexpected error: {exc}"
                    )
                )

        self._cache[ip_str] = results
        return results

    def _mark_rate_limited(self, provider_name: str) -> None:
        if provider_name not in self._rate_limited:
            self._rate_limited.add(provider_name)
            logger.warning("[%s] Kota doldu; kalan IP'ler bu sağlayıcıya sorulmayacak.", provider_name)

    @staticmethod
    def _validate_ip(ip: str) -> IPAddressType:
        """IP adresinin geçerli bir IPv4/IPv6 adresi olduğunu doğrular ve nesne olarak döner."""
        try:
            return ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError(f"Geçersiz IP adresi: {ip!r}") from exc


# ======================================================================
# FACTORIES
# ======================================================================


class BoundedAdapter(HTTPAdapter):
    """Yanıtın toplam süresini ve boyunu sınırlayan taşıyıcı."""

    def send(self, request: requests.PreparedRequest, *args: Any, **kwargs: Any) -> requests.Response:
        """İsteği ayrı iş parçacığında yapar: başlıkları damlatan sunucu ancak böyle bırakılabilir."""
        outcome: list[requests.Response | BaseException] = []

        def run() -> None:
            try:
                response = super(BoundedAdapter, self).send(request, *args, **kwargs | {"stream": True})
                self._read_body(response)
                outcome.append(response)
            except BaseException as exc:  # çağıran iş parçacığında yeniden fırlatılır
                outcome.append(exc)

        worker = threading.Thread(target=run, name="tehdit-istihbarati", daemon=True)
        worker.start()
        worker.join(config.THREAT_INTEL_TOTAL_TIMEOUT_SECONDS)
        if not outcome:
            raise requests.exceptions.ReadTimeout("Yanıt toplam süre sınırında tamamlanmadı", request=request)
        if isinstance(outcome[0], BaseException):
            raise outcome[0]
        return outcome[0]

    @staticmethod
    def _read_body(response: requests.Response) -> None:
        """Gövdeyi sınırlar içinde okuyup `response.content` yapar."""
        body = bytearray()
        started = monotonic()
        try:
            while chunk := response.raw.read1(_CHUNK_BYTES, decode_content=True):
                body += chunk
                if len(body) > config.THREAT_INTEL_MAX_RESPONSE_BYTES:
                    raise requests.exceptions.RequestException("Yanıt boyut sınırını aştı")
                elapsed = monotonic() - started
                if (
                    elapsed > config.THREAT_INTEL_REQUEST_TIMEOUT_SECONDS
                    and len(body) < elapsed * config.THREAT_INTEL_MIN_BYTES_PER_SECOND
                ):
                    raise requests.exceptions.ReadTimeout("Yanıt çok yavaş geliyor")
        except urllib3.exceptions.ReadTimeoutError as exc:
            raise requests.exceptions.ReadTimeout(exc) from exc
        except urllib3.exceptions.HTTPError as exc:
            raise requests.exceptions.ConnectionError(exc) from exc
        finally:
            response.close()
        response._content, response._content_consumed = bytes(body), True


def build_default_session(
    pool_connections: int | None = None,
    pool_maxsize: int | None = None,
    allowed_methods: tuple[str, ...] | None = None,
) -> requests.Session:
    """Exponential backoff'lu retry stratejisi mount edilmiş bir Session üretir."""
    actual_connections = pool_connections if pool_connections is not None else config.THREAT_INTEL_POOL_CONNECTIONS
    actual_maxsize = pool_maxsize if pool_maxsize is not None else config.THREAT_INTEL_POOL_MAXSIZE
    actual_methods = allowed_methods if allowed_methods is not None else config.THREAT_INTEL_ALLOWED_METHODS

    max_retries = config.THREAT_INTEL_MAX_RETRIES

    retry_strategy = Retry(
        total=max_retries,
        connect=max_retries,
        read=max_retries,
        status=max_retries,
        backoff_factor=config.THREAT_INTEL_BACKOFF_FACTOR_SECONDS,
        status_forcelist=config.THREAT_INTEL_RETRY_STATUS_CODES,
        allowed_methods=frozenset(actual_methods),
        raise_on_status=False,
        respect_retry_after_header=True,
        retry_after_max=config.THREAT_INTEL_RETRY_AFTER_MAX_SECONDS,
    )
    adapter = BoundedAdapter(
        max_retries=retry_strategy,
        pool_connections=actual_connections,
        pool_maxsize=actual_maxsize,
    )

    session = requests.Session()
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def build_default_providers(session: requests.Session) -> list[ThreatIntelProvider]:
    """.env dosyasından okunan API anahtarlarıyla tüm provider'ları üretir."""
    return [
        VirusTotalProvider(session, os.getenv(config.VIRUSTOTAL_API_KEY_ENV)),
        AbuseIPDBProvider(session, os.getenv(config.ABUSEIPDB_API_KEY_ENV)),
        AlienVaultOTXProvider(session, os.getenv(config.OTX_API_KEY_ENV)),
    ]
