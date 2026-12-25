# modules/exporters/pdf_document.py
"""
Automated PCAP Forensic Analysis Tool - PDF raporunun bölümleri.

Yalnız `pdf_exporter` içe aktarır: ReportLab kurulu değilse bu modül hiç yüklenmez.
"""
import base64
from pathlib import Path
from typing import Any, Final

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    CondPageBreak,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from modules.charts import ChartBuilder, build_chart_sections
from modules.exporters.base import ExportPayload
from modules.exporters.pdf_layout import (
    PAGE_MARGIN,
    build_styles,
    data_table_style,
    esc,
    key_value_table,
    longest_word_width,
    measured_column_width,
    numbered_canvas_factory,
    register_fonts,
    scaled_image,
)
from modules.intel_consensus import CONSENSUS_SEVERITY_ORDER, summarize_threat_intel
from modules.output_paths import display_name
from modules.presentation import (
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
from modules.risk import SEVERITY_PRIORITY

# Beyaz kâğıt için koyulaştırılmış önem derecesi renkleri (HTML raporun koyu
# tema paletiyle aynı renk ailesi, farklı ton -- bkz. modül docstring'i).
_SEVERITY_COLORS: Final[dict[str, str]] = {
    "CRITICAL": "#b91c1c",
    "HIGH": "#c2410c",
    "MEDIUM": "#a16207",
    "LOW": "#15803d",
    "INFO": "#0369a1",
}

# Risk özetindeki `risk_class` KÜÇÜK harflidir ("critical", "high", ... --
# HTML'de CSS sınıf adı olarak kullanılıyor) ve ayrıca `_SEVERITY_COLORS`'ta
# karşılığı olmayan bir "clean" değeri alabilir. Doğrudan `_SEVERITY_COLORS`
# ile aramak bu yüzden HER ZAMAN varsayılana düşüyordu: PDF'teki "Risk
# Seviyesi" satırı, KRİTİK bir capture'da bile nötr gri basılıyordu.
_RISK_CLASS_COLORS: Final[dict[str, str]] = {
    "clean": "#15803d",
    "low": "#15803d",
    "medium": "#a16207",
    "high": "#c2410c",
    "critical": "#b91c1c",
}

_DEFAULT_TEXT_COLOR: Final[str] = "#0f172a"

# TI uzlaşı sıralaması, etiketlerin ÜRETİLDİĞİ yerden türetilir
# (intel_consensus.CONSENSUS_SEVERITY_ORDER). Buradaki sözlüğü elle tutmak, iki
# listeyi senkron tutma yükü ve SESSİZ bir hata modu demekti: eşleşmeyen bir
# etiket varsayılan sıraya düşüp adli tablonun en altına iniyordu.
_CONSENSUS_ORDER: Final[dict[str, int]] = {
    label: index for index, label in enumerate(CONSENSUS_SEVERITY_ORDER)
}


def write_document(payload: ExportPayload, output_path: Path) -> None:
    """Belgeyi dizer ve diske yazar."""
    regular, bold = register_fonts()
    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=PAGE_MARGIN * mm,
        rightMargin=PAGE_MARGIN * mm,
        topMargin=PAGE_MARGIN * mm,
        bottomMargin=(PAGE_MARGIN + 5) * mm,
        title=f"PCAP Adli Analiz Raporu - {display_name(payload.source_file)}",
        author="Automated PCAP Forensic Analysis Tool",
        subject="Network forensic analysis report",
    )
    story = _build_story(payload, build_styles(regular, bold), document.width)
    document.build(story, canvasmaker=numbered_canvas_factory(regular))


def _build_story(payload: ExportPayload, styles: dict[str, ParagraphStyle], width: float) -> list[Any]:
    """Belgenin tüm bölümlerini sırayla tek bir flowable listesine dizer."""
    story: list[Any] = []
    story += _header_section(payload, styles, width)
    story += _risk_section(payload, styles, width)
    story += _traffic_section(payload, styles, width)
    story += _findings_section(payload, styles, width)
    story += _threat_intel_section(payload, styles, width)
    story += _settings_section(payload, styles, width)
    story += _traffic_tables(payload, styles, width)
    story += _charts_section(payload, styles, width)
    return story


def _header_section(payload: ExportPayload, styles: dict[str, ParagraphStyle], width: float) -> list[Any]:
    """Başlık + delil (chain of custody) bilgileri."""
    rows = [
        ("Kaynak Dosya", display_name(payload.source_file)),
        # SHA-256 tek satıra sığmaz; Paragraph içinde sarılması için
        # aşağıda hücre paragrafa çevriliyor.
        ("SHA-256", payload.sha256 or "Hesaplanamadı"),
        ("Üretim Zamanı", payload.generated_at.strftime("%d.%m.%Y %H:%M:%S %z")),
        ("Analiz Süresi", f"{payload.analysis_duration_seconds:.2f} sn"),
        ("Araç Sürümü", payload.tool_version),
    ]
    # Eksik işlenmiş delil, belgenin en başındaki delil tablosunda yer alır.
    rows += [("UYARI: Eksik Delil", note) for note in payload.statistics.capture_notes]
    rows += [("UYARI: Çalışmayan Kural", note) for note in describe_failed_rules(payload.details)]
    if note := describe_changed_settings(payload.details):
        rows.append(("UYARI: Değişen Eşik", note))
    return [
        Paragraph("PCAP ADLİ ANALİZ RAPORU", styles["title"]),
        Paragraph(
            "Otomatik ağ trafiği adli analiz belgesi — Digital Forensics &amp; Incident Response",
            styles["subtitle"],
        ),
        Paragraph("1. Delil Bilgileri", styles["heading"]),
        key_value_table(rows, styles, width),
    ]


def _risk_section(payload: ExportPayload, styles: dict[str, ParagraphStyle], width: float) -> list[Any]:
    """Risk seviyesi, ağırlıklı skor ve önem derecesi dağılımı."""
    summary = payload.risk_summary
    severity_row = [Paragraph("<b>Önem</b>", styles["cell"])]
    count_row = [Paragraph("<b>Adet</b>", styles["cell"])]
    for severity, count in summary.severity_counts.items():
        severity_row.append(
            Paragraph(
                f'<font color="{_SEVERITY_COLORS.get(severity, "#0f172a")}"><b>{esc(severity)}</b></font>',
                styles["cell"],
            )
        )
        count_row.append(Paragraph(str(count), styles["cell"]))

    distribution = Table([severity_row, count_row], colWidths=[width / 6.0] * 6)
    distribution.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ALIGN", (1, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )

    risk_level = esc(format_risk_level(summary.risk_level, payload.details, payload.statistics.capture_notes))
    level_color = _RISK_CLASS_COLORS.get(summary.risk_class, _DEFAULT_TEXT_COLOR)
    return [
        Paragraph("2. Risk Özeti", styles["heading"]),
        key_value_table(
            [
                ("Risk Seviyesi", f'<font color="{level_color}"><b>{risk_level}</b></font>'),
                # Skor sınırsız bir ağırlıklı toplamdır (CRITICAL 30, HIGH 15,
                # MEDIUM 5, LOW 1); 100'lük bir ölçek DEĞİLDİR. Belgede bu
                # açıkça yazılmazsa "95" değeri yüzde sanılır.
                ("Risk Skoru", f"{summary.risk_score} (ağırlıklı toplam; tekrar sayılmaz, üst sınırı yoktur)"),
                ("Toplam Bulgu", str(summary.total_findings)),
            ],
            styles,
            width,
            pre_escaped=True,
        ),
        Spacer(1, 6),
        distribution,
    ]


def _traffic_section(payload: ExportPayload, styles: dict[str, ParagraphStyle], width: float) -> list[Any]:
    """Trafik özeti kartlarının PDF karşılığı (HTML raporla aynı değerler)."""
    stats = prepare_statistics_for_template(payload.statistics)
    duplicates = payload.statistics.duplicate_packets
    partly_read = describe_partly_read(payload.statistics.partly_read_requests)
    rows = [
        ("Toplam Paket", f"{stats['total_packets']:,}"),
        *([("Sayılmayan İkinci Kopya", f"{duplicates:,} paket")] if duplicates else []),
        *([("Kısmen İncelenen İstek", esc(partly_read))] if partly_read else []),
        ("Toplam Boyut", stats["total_bytes_formatted"]),
        ("Capture Süresi", stats["duration_formatted"]),
        ("İlk Paket", stats["start_time_formatted"]),
        ("Son Paket", stats["end_time_formatted"]),
        ("IPv4 / IPv6", f"{stats['ipv4_count']:,} / {stats['ipv6_count']:,}"),
        ("TCP / UDP", f"{stats['tcp_count']:,} / {stats['udp_count']:,}"),
        # HTTPS iki taşıma üzerinde koşar: TLS (TCP) ve QUIC (UDP/HTTP-3).
        ("TLS / QUIC (HTTPS)", f"{stats['tls_count']:,} / {stats['quic_count']:,}"),
        ("HTTP / DNS", f"{stats['http_count']:,} / {stats['dns_count']:,}"),
        ("En Aktif Kaynak IP", stats["top_source_ip"] or "—"),
    ]
    return [
        Paragraph("3. Trafik Özeti", styles["heading"]),
        key_value_table(rows, styles, width),
    ]


def _finding_row(row: dict[str, Any], styles: dict[str, ParagraphStyle]) -> list[Paragraph]:
    """Tek bir bulgunun tablo satırı."""
    severity = row["severity"].value
    color = _SEVERITY_COLORS.get(severity, "#0f172a")
    endpoint = esc(row["source_display"])
    if row["destination_display"]:
        endpoint += f" →<br/>{esc(row['destination_display'])}"

    evidence_lines = "<br/>".join(
        # Liste kanıtları "\n" ile ayrılır; Paragraph bunu boşluğa çevirip
        # örneklenen alan adlarını tek bir metin gibi birleştiriyordu.
        f'<font color="#475569">{esc(label)}:</font> '
        + esc(value).replace("\n", "<br/>")
        for label, value in row["evidence_display"]
    )
    detail = f"<b>{esc(row['title'])}</b><br/>{esc(row['description'])}"
    if evidence_lines:
        detail += f"<br/>{evidence_lines}"

    return [
        Paragraph(f'<font color="{color}"><b>{esc(severity)}</b></font>', styles["cell"]),
        Paragraph(esc(row["rule_id"]), styles["cell"]),
        Paragraph(endpoint, styles["cell"]),
        Paragraph(esc(row["formatted_timestamp"]), styles["cell"]),
        Paragraph(detail, styles["cell"]),
    ]


def _finding_widths(rows: list[dict[str, Any]], styles: dict[str, ParagraphStyle], width: float) -> list[float]:
    """Bulgu tablosunun sütun genişlikleri."""
    # "Önem" ve "Kural" sütunları ÖLÇÜLEREK boyutlandırılır; kalan alan
    # açıklamaya verilir.
    #
    # NEDEN SABİT ORAN YETMİYOR: bu iki sütunun içeriği bölünemez tek
    # kelimelerdir (bir önem etiketi, bir kural kimliği). Sığmadıklarında
    # ReportLab onları kelime ORTASINDAN kırar. Ölçüldü: sabit oranla
    # "SEC-LONG-DOMAIN-001" PDF'te "SEC-LONG-DOMAIN-0" + "01" olarak
    # basılıyordu -- veri kaybolmuyor ama kural kimliği aranamaz,
    # kopyalanamaz ve okuyana yazım hatası gibi görünür hale geliyordu.
    # Sabit oranı büyütmek de çözüm değil: her yeni kural kimliği daha
    # uzun olabilir ve sorun sessizce geri döner. Açıklama sütunu ise
    # doğal olarak sarılabildiği için daralmadan etkilenmez.
    cell_style, bold_style = styles["cell"], styles["cell_bold"]
    # Önem etiketi hücrede <b> ile basıldığı için KALIN yüzle ölçülür.
    severity_width = measured_column_width(
        [str(row["severity"].value) for row in rows],
        bold_style, "Önem", bold_style, width, max_ratio=0.16,
    )
    # Kural kimliği normal yüzle basılır, başlığı kalındır.
    rule_width = measured_column_width(
        [str(row["rule_id"]) for row in rows],
        cell_style, "Kural", bold_style, width, max_ratio=0.32,
    )
    endpoint_width = width * 0.19
    time_width = width * 0.13
    detail_width = width - (severity_width + rule_width + endpoint_width + time_width)
    return [severity_width, rule_width, endpoint_width, time_width, detail_width]


def _findings_section(payload: ExportPayload, styles: dict[str, ParagraphStyle], width: float) -> list[Any]:
    """Tehdit bulguları tablosu (gruplanmış + önem sırasına dizilmiş)."""
    story: list[Any] = [Paragraph("4. Tehdit Bulguları", styles["heading"])]

    if not payload.findings:
        story.append(
            Paragraph(
                "Tespit motorunun kuralları bu capture üzerinde bulgu üretmedi. "
                "Bu, trafiğin zararsız olduğunun KANITI DEĞİLDİR: yalnızca "
                "tanımlı kuralların eşiklerini aşan bir davranış görülmediği "
                "anlamına gelir.",
                styles["body"],
            )
        )
        return story

    display = sorted(
        group_recurring_findings(payload.findings),
        key=lambda finding: SEVERITY_PRIORITY[finding.severity],
    )
    rows = prepare_findings_for_template(display, payload.statistics.ip_hostname_map)

    header = [
        Paragraph("<b>Önem</b>", styles["cell_header"]),
        Paragraph("<b>Kural</b>", styles["cell_header"]),
        Paragraph("<b>Kaynak → Hedef</b>", styles["cell_header"]),
        Paragraph("<b>Zaman</b>", styles["cell_header"]),
        Paragraph("<b>Açıklama ve Kanıt</b>", styles["cell_header"]),
    ]
    table_data = [header, *(_finding_row(row, styles) for row in rows)]

    table = Table(
        table_data,
        colWidths=_finding_widths(rows, styles, width),
        # repeatRows=1: tablo sayfa taştığında başlık satırı her yeni
        # sayfada yeniden basılır. Aksi halde ikinci sayfadan itibaren
        # hangi sütunun ne olduğu anlaşılamaz.
        repeatRows=1,
        # Kanıt hücresi bir sayfadan uzun olabilir (10 adet 250 karakterlik
        # alan adı yeterlidir). Bölünemeyen satır LayoutError fırlatıyor ve
        # PDF HİÇ üretilemiyordu; adları saldırgan belirlediği için bu, kendi
        # trafiğinin raporunu engellemenin bir yoluydu.
        splitInRow=1,
    )
    table.setStyle(data_table_style())
    story.append(table)
    return story


def _threat_intel_section(payload: ExportPayload, styles: dict[str, ParagraphStyle], width: float) -> list[Any]:
    """Threat Intelligence uzlaşı tablosu."""
    story: list[Any] = [Paragraph("5. Threat Intelligence", styles["heading"])]
    story += [Paragraph(esc(line), styles["body"]) for line in describe_intel_coverage(payload.details)]
    summaries = summarize_threat_intel(payload.threat_intel)

    if not summaries:
        story.append(
            Paragraph(
                "Threat Intelligence zenginleştirmesi çalıştırılmadı ya da "
                "sorgulanacak genel (routable) IP bulunamadı. Bu, IP'lerin "
                "temiz olduğu anlamına GELMEZ.",
                styles["body"],
            )
        )
        return story

    header = [
        Paragraph("<b>IP</b>", styles["cell_header"]),
        Paragraph("<b>Uzlaşı</b>", styles["cell_header"]),
        Paragraph("<b>Değerlendirme</b>", styles["cell_header"]),
        Paragraph("<b>Sağlayıcı Sonuçları</b>", styles["cell_header"]),
    ]
    table_data: list[list[Any]] = [header]

    for summary in sorted(
        summaries, key=lambda s: (_CONSENSUS_ORDER.get(s.consensus_label, 99), s.ip)
    ):
        color = _SEVERITY_COLORS.get(summary.consensus_class, "#0f172a")
        provider_lines = "<br/>".join(
            f"{esc(result.source)}: {_verdict_text(result)}" for result in summary.results
        )
        table_data.append(
            [
                Paragraph(esc(summary.ip), styles["cell"]),
                Paragraph(
                    f'<font color="{color}"><b>{esc(summary.consensus_label)}</b></font>',
                    styles["cell"],
                ),
                Paragraph(esc(summary.consensus_detail), styles["cell"]),
                Paragraph(provider_lines, styles["cell"]),
            ]
        )

    table = Table(
        table_data,
        colWidths=[width * ratio for ratio in (0.18, 0.13, 0.345, 0.345)],
        repeatRows=1,
        splitInRow=1,
    )
    table.setStyle(data_table_style())
    story.append(table)
    story.append(Spacer(1, 5))
    story.append(
        Paragraph(
            "Ham skorlar sağlayıcıya özgüdür ve birbiriyle karşılaştırılamaz: "
            "VirusTotal = işaretleyen motor sayısı, AbuseIPDB = 0-100 güven "
            "skoru, OTX = pulse sayısı.",
            styles["muted"],
        )
    )
    return story





def _verdict_text(result: Any) -> str:
    """Tek bir sağlayıcı sonucunu kısa metne çevirir (üç durumu koruyarak)."""
    if result.provider_error_code is not None:
        return f'<font color="#475569">yanıt yok ({esc(result.provider_error_code.value)})</font>'
    if result.is_malicious is None:
        # None "temiz" DEĞİLDİR; sağlayıcı hüküm verememiştir.
        return '<font color="#475569">hüküm yok</font>'
    verdict = "ZARARLI" if result.is_malicious else "temiz"
    color = _SEVERITY_COLORS["CRITICAL"] if result.is_malicious else _SEVERITY_COLORS["LOW"]
    score = "" if result.raw_score is None else f" (ham skor: {esc(result.raw_score)})"
    return f'<font color="{color}">{verdict}</font>{score}'


def _traffic_tables(payload: ExportPayload, styles: dict[str, ParagraphStyle], width: float) -> list[Any]:
    """En büyük bağlantılar ve TLS adları; HTML raporla aynı satırlar."""
    story: list[Any] = []
    for table in build_traffic_tables(payload.statistics):
        weights = [
            longest_word_width(column, styles) for column in zip(table.header, *table.rows, strict=True)
        ]
        cells = [[Paragraph(esc(name), styles["cell_header"]) for name in table.header]]
        cells += [[Paragraph(esc(value), styles["cell"]) for value in row] for row in table.rows]
        story += [
            CondPageBreak(60 * mm),  # başlık, tablosundan ayrı sayfada kalmasın
            Paragraph(f"EK: {esc(table.title)}", styles["heading"]),
            Paragraph(esc(table.note), styles["muted"]),
            Spacer(1, 4),
            Table(
                cells, colWidths=[width * weight / sum(weights) for weight in weights], repeatRows=1,
                splitInRow=1, style=data_table_style(),
            ),
        ]
    return story


def _settings_section(payload: ExportPayload, styles: dict[str, ParagraphStyle], width: float) -> list[Any]:
    """Bulguların hangi eşiklerle üretildiği."""
    rows = describe_settings(payload.details)
    if not rows:
        return []
    return [
        Paragraph("6. Kullanılan Eşikler", styles["heading"]),
        key_value_table(rows, styles, width, label_width=80 * mm),
    ]


def _charts_section(payload: ExportPayload, styles: dict[str, ParagraphStyle], width: float) -> list[Any]:
    """Grafikler; belgenin sonunda ek olarak yer alır.

    Sonda olmalarının sebebi: bulgular ve risk özeti kararı belirleyen
    bilgidir, grafikler ise onu destekleyen görsel kanıttır. Basılı bir
    raporu okuyan kişi ilk sayfada sonucu görmelidir.
    """
    sections = build_chart_sections(payload.statistics, ChartBuilder())
    if not sections:
        return []

    story: list[Any] = [PageBreak(), Paragraph("EK: Trafik Grafikleri", styles["heading"])]
    for section in sections:
        story.append(
            KeepTogether(
                [
                    Paragraph(f"<b>{esc(section.title)}</b>", styles["body"]),
                    Paragraph(esc(section.description), styles["muted"]),
                    Spacer(1, 4),
                    scaled_image(base64.b64decode(section.image), width),
                    Spacer(1, 10),
                ]
            )
        )
    return story
