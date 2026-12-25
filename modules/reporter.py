"""HTML rapor üretim modülü — PCAP Forensic Analysis Tool.

Sorumluluk
----------
Bu modül; Statistics, Threat Detector (ve Threat Intel) çıktısını
tek dosyalık, tamamen offline çalışan profesyonel bir HTML rapora
dönüştürür. Görünüm (Jinja2 template) ile üretim mantığı (bu dosya)
kesin olarak birbirinden ayrılmıştır.

Mimari
------
    GeneralStatistics ─┐
    Sequence[ThreatFinding] ─┼─> Reporter.generate() ─> report.html
    dict[str, list[NormalizedIOCResult]] ─┤
    ReportMetadata ─┘
                    │
                    ├─ ChartBuilder       (matplotlib -> base64 PNG & TableRow)
                    └─ compute_risk_summary  (severity ağırlıklı skor)

Neden bu ayrım (Single Responsibility + testability):
    - ChartBuilder: yalnızca "veri -> görsel ve tablo" dönüşümünden sorumludur,
      Jinja2'den veya dosya sisteminden habersizdir -> saf birim testi.
    - compute_risk_summary: yalnızca "bulgu listesi -> risk skoru"
      hesaplar, yan etkisi yoktur -> saf fonksiyon, saf test.
    - Reporter: yalnızca orkestrasyon yapar (girdi doğrulama, çağrı
      sırası, dosya yazma) -> mock'lanabilir bağımlılıklarla test edilir.

Offline gereksinimi: Üretilen grafikler harici bir .png dosyasına referans
vermez; base64 olarak HTML içine gömülür. Böylece rapor tek dosya olarak
taşınabilir ve internet bağlantısı olmayan bir adli inceleme
istasyonunda da açılabilir.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from jinja2 import Environment, FileSystemLoader, select_autoescape
from jinja2.exceptions import TemplateError, UndefinedError

import config
from modules.charts import ChartBuilder, ChartSection, build_chart_sections
from modules.integrity import compute_sha256
from modules.intel_consensus import ThreatIntelSummary, summarize_threat_intel
from modules.models import AnalysisDetails, GeneralStatistics, ThreatFinding
from modules.output_paths import display_name, resolve_output_dir, resolve_output_stem
from modules.presentation import (
    ReportTable,
    build_traffic_tables,
    describe_changed_settings,
    describe_failed_rules,
    describe_intel_coverage,
    describe_partly_read,
    describe_settings,
    format_risk_level,
    group_recurring_findings,
    prepare_findings_for_template,
    prepare_statistics_for_template,
)
from modules.risk import SEVERITY_ORDER, SEVERITY_PRIORITY, RiskSummary, compute_risk_summary
from modules.threat_intel import NormalizedIOCResult

logger = logging.getLogger(__name__)

_TEMPLATE_DIR: Final[Path] = Path(__file__).resolve().parent.parent / "templates"
_TEMPLATE_NAME: Final[str] = "report.html.j2"
# Sürüm tek kaynaktan (config) okunur; rapordaki "Araç Sürümü" alanı adli bir
# belgenin parçası olduğu için bu değerin başka yerlerdeki sürümlerle
# çelişmemesi gerekir.
_TOOL_VERSION: Final[str] = config.TOOL_VERSION


class ReportGenerationError(Exception):
    """Rapor üretimi başarısız olduğunda fırlatılır (Fail Fast)."""


@dataclass(frozen=True, slots=True)
class ReportMetadata:
    """Raporun 'Genel Özet' bölümünde gösterilecek meta veriler."""

    source_file: str
    analysis_duration_seconds: float
    sha256: str | None = None
    tool_version: str = _TOOL_VERSION
    python_version: str = field(
        default_factory=lambda: f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    )
    # UTC: rapordaki diğer tüm zamanlar UTC'dir; dilimi yazılmamış bir yerel saat
    # onlarla karıştırılırdı.
    generated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class Reporter:
    """Analiz sonuçlarını tek dosyalık, offline HTML rapora dönüştürür.

    Sorumluluk (Single Responsibility): Bu sınıf yalnızca *orkestrasyon*
    yapar — grafik/tablo üretimini ``ChartBuilder``'a, risk hesaplamasını
    ``compute_risk_summary``'ye, görünümü Jinja2 şablonuna devreder.
    Böylece şablon değişse bile Python kodu, algoritma değişse bile
    şablon etkilenmez (View/Controller ayrımı).
    """

    def __init__(
        self,
        template_dir: Path | None = None,
        template_name: str = _TEMPLATE_NAME,
        chart_builder: ChartBuilder | None = None,
    ) -> None:
        resolved_dir = template_dir or _TEMPLATE_DIR
        if not resolved_dir.is_dir():
            raise ReportGenerationError(f"Şablon dizini bulunamadı: {resolved_dir}")

        self._env = Environment(
            loader=FileSystemLoader(str(resolved_dir)),
            autoescape=select_autoescape(enabled_extensions=("html", "j2")),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self._template_name = template_name
        self._chart_builder = chart_builder or ChartBuilder()
        logger.debug("Reporter başlatıldı. Şablon dizini: %s", resolved_dir)

    def generate(
        self,
        statistics: GeneralStatistics,
        findings: Sequence[ThreatFinding],
        threat_intel: dict[str, list[NormalizedIOCResult]],
        source_file: Path,
        analysis_duration: float,
        sha256: str | None = None,
        details: AnalysisDetails | None = None,
    ) -> Path:
        """Analiz sonuçlarından tek dosyalık HTML rapor üretir.

        Args:
            statistics: Statistics modülünün ürettiği genel istatistikler.
            findings: Threat Detector'ın ürettiği bulgular (sıra önemsiz,
                bu metod severity'ye göre yeniden sıralar).
            threat_intel: Threat Intel modülünden gelen IOC sonuçları.
            source_file: Analiz edilen PCAP kaynak dosya yolu.
            analysis_duration: Analiz süresi (saniye cinsinden).
            sha256: Kaynak dosyanın önceden hesaplanmış SHA-256 özeti.
                Verilmezse burada hesaplanır. Parametre, aynı çalıştırmada
                hem HTML raporu hem de JSON/CSV/PDF export'ları üretilirken
                GB boyutundaki bir delil dosyasının iki kez baştan sona
                okunmasını önlemek için vardır (bkz. main.py).
            details: Analizin eksiksizliği (çalışmayan kurallar); verilmezse
                eksiksiz sayılır.

        Returns:
            Yazılan rapor dosyasının ``Path`` nesnesi.

        Raises:
            ReportGenerationError: Girdi doğrulaması, şablon render'ı veya
                dosya yazma aşamasında hata oluşursa (Fail Fast — hatalı
                durum en erken noktada, açık bir mesajla yükseltilir).
        """
        metadata = ReportMetadata(
            source_file=display_name(source_file),
            analysis_duration_seconds=analysis_duration,
            sha256=sha256 if sha256 is not None else compute_sha256(source_file),
        )

        # Çıktı klasörü (clean / malicious) capture'ın üst klasöründen türetilir.
        # Kural export katmanıyla PAYLAŞILIR (modules/output_paths.py): aynı
        # capture'ın HTML raporu ile JSON/CSV/PDF çıktıları aynı klasöre düşmeli.
        output_stem = resolve_output_stem(source_file, metadata.sha256)
        output_path = resolve_output_dir(source_file) / f"{output_stem}_report.html"

        logger.info(
            "Generating report for %s (%d packets)...",
            metadata.source_file,
            statistics.total_packets,
        )
        self._validate_inputs(statistics, metadata, output_path)

        # Ham liste verilir: bulgu sayıları gruplanmamış kalmalı. Aynı olayın
        # tekrarlarını skordan `compute_risk_summary` kendisi ayıklar.
        risk_summary = compute_risk_summary(findings)

        # Rapor GÖRÜNÜMÜ için: aynı (rule_id, source, destination) için
        # tekrar eden bulgular tek satırda özetlenir, ardından severity'ye
        # göre sıralanır ve şablonun beklediği (formatted_timestamp vb.)
        # sunum alanlarıyla zenginleştirilir.
        display_findings = self._sort_findings_by_severity(
            group_recurring_findings(findings)
        )
        findings_rows = prepare_findings_for_template(
            display_findings, statistics.ip_hostname_map
        )

        charts_list = self._build_charts_list(statistics)

        html = self._render(
            metadata=metadata,
            statistics=prepare_statistics_for_template(statistics),
            findings=findings_rows,
            threat_intel=summarize_threat_intel(threat_intel),
            risk_summary=risk_summary,
            charts=charts_list,
            traffic_tables=build_traffic_tables(statistics),
            details=details,
        )
        self._write(html, output_path)

        logger.info(
            "Rapor başarıyla oluşturuldu: %s (%d bulgu, %d satırda gruplandı, risk seviyesi: %s)",
            output_path,
            len(findings),
            len(findings_rows),
            risk_summary.risk_level,
        )
        return output_path

    def _build_charts_list(self, statistics: GeneralStatistics) -> list[ChartSection]:
        """Grafik bölümlerini üretir (bkz. modül seviyesindeki build_chart_sections)."""
        return build_chart_sections(statistics, self._chart_builder)

    def _render(
        self,
        *,
        metadata: ReportMetadata,
        statistics: dict[str, Any],
        findings: list[dict[str, Any]],
        threat_intel: list[ThreatIntelSummary],
        risk_summary: RiskSummary,
        charts: list[ChartSection],
        traffic_tables: Sequence[ReportTable] = (),
        details: AnalysisDetails | None = None,
    ) -> str:
        """Hazırlanan verileri Jinja2 şablonuna aktararak HTML metnini oluşturur."""
        details = details or AnalysisDetails()
        try:
            template = self._env.get_template(self._template_name)
            return template.render(
                metadata=metadata,
                statistics=statistics,
                findings=findings,
                threat_intel=threat_intel,
                risk_summary=risk_summary,
                charts=charts,
                severity_order=SEVERITY_ORDER,
                failed_rule_notes=describe_failed_rules(details),
                intel_coverage_notes=describe_intel_coverage(details),
                partly_read_note=describe_partly_read(statistics.get("partly_read_requests", 0)),
                traffic_tables=traffic_tables,
                settings_rows=describe_settings(details),
                changed_settings_note=describe_changed_settings(details),
                risk_level_text=format_risk_level(
                    risk_summary.risk_level, details, statistics.get("capture_notes", ())
                ),
            )
        except UndefinedError as exc:
            logger.error("Şablonda tanımlanmamış değişken hatası (UndefinedError): %s", exc)
            raise ReportGenerationError(
                f"Şablon render hatası (Tanımsız Değişken): {exc}"
            ) from exc
        except TemplateError as exc:
            raise ReportGenerationError(f"Şablon render hatası: {exc}") from exc

    @staticmethod
    def _write(html: str, output_path: Path) -> None:
        """Üretilen HTML metnini belirtilen hedef dosyaya yazar."""
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(html, encoding="utf-8")
        except OSError as exc:
            raise ReportGenerationError(f"Rapor dosyaya yazılamadı: {exc}") from exc

    @staticmethod
    def _sort_findings_by_severity(findings: Sequence[ThreatFinding]) -> list[ThreatFinding]:
        """En kritik bulgular en üstte görünsün: CRITICAL > HIGH > MEDIUM > LOW > INFO."""
        return sorted(findings, key=lambda f: SEVERITY_PRIORITY[f.severity])

    @staticmethod
    def _validate_inputs(
        statistics: GeneralStatistics, metadata: ReportMetadata, output_path: Path
    ) -> None:
        """Fail Fast: Hatalı girdi durumunda işlemi derhal durdurur."""
        if statistics is None:
            raise ReportGenerationError("statistics None olamaz.")
        if metadata is None:
            raise ReportGenerationError("metadata None olamaz.")
        if output_path.is_dir():
            raise ReportGenerationError(
                f"Çıktı yolu bir dosya olmalıdır, ancak bir dizin belirtildi: '{output_path}'"
            )
        if output_path.suffix.lower() not in {".html", ".htm"}:
            raise ReportGenerationError(
                f"Çıktı dosyası .html veya .htm uzantılı olmalı, alınan: '{output_path.suffix}'"
            )
