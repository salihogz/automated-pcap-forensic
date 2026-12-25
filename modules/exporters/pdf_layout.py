# modules/exporters/pdf_layout.py
"""
Automated PCAP Forensic Analysis Tool - PDF yapı taşları: yazı tipi, stiller, tablolar, altbilgi.

Rapor içeriğini bilmez; bölümler `pdf_document` içindedir.
"""
import io
import logging
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final
from xml.sax.saxutils import escape

import matplotlib
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFError, TTFont
from reportlab.pdfgen import canvas as pdf_canvas
from reportlab.platypus import Image, Paragraph, Table, TableStyle

logger = logging.getLogger(__name__)

PAGE_MARGIN: Final[float] = 15  # mm cinsinden; kullanılan yerde mm ile çarpılır
_MAX_CHART_HEIGHT_MM: Final[float] = 95.0

# ======================================================================
# YAZI TİPİ
# ======================================================================
# ReportLab'in gömülü Helvetica'sı WinAnsi (cp1252) kodlamasını kullanır ve
# Türkçe alfabenin ğ, Ğ, ş, Ş, ı, İ harflerini İÇERMEZ -- bu harfler PDF'te
# boş kutu ya da yanlış karakter olarak çıkar. Projenin tüm metinleri Türkçe
# olduğu için bu, kabul edilebilir bir kayıp değildir.
#
# Çözüm: tam Unicode kapsamına sahip DejaVu Sans'ı gömmek. Yeni bir bağımlılık
# GEREKMEZ -- DejaVu, matplotlib'in varsayılan yazı tipidir ve zaten kurulu bir
# runtime bağımlılığı olan matplotlib ile birlikte gelir.
_FONT_REGULAR: Final[str] = "DejaVuSans"
_FONT_BOLD: Final[str] = "DejaVuSans-Bold"

# DejaVu bulunamazsa (matplotlib kurulumu budanmışsa) belge yine de üretilir,
# yalnızca bazı Türkçe harfler bozulur. Fail Soft: eksik bir yazı tipi
# yüzünden adli çıktıyı hiç üretmemek daha kötü bir sonuçtur; durum loglanır.
_FALLBACK_FONT_REGULAR: Final[str] = "Helvetica"
_FALLBACK_FONT_BOLD: Final[str] = "Helvetica-Bold"

_fonts_ready: bool | None = None


def register_fonts() -> tuple[str, str]:
    """DejaVu Sans'ı ReportLab'e kaydeder; (normal, kalın) yazı tipi adlarını döndürür.

    Kayıt süreç ömrü boyunca bir kez yapılır (ReportLab global bir kayıt
    defteri tutar); sonuç `_fonts_ready` içinde önbelleklenir.
    """
    global _fonts_ready

    if _fonts_ready is True:
        return _FONT_REGULAR, _FONT_BOLD
    if _fonts_ready is False:
        return _FALLBACK_FONT_REGULAR, _FALLBACK_FONT_BOLD

    font_dir = Path(matplotlib.get_data_path()) / "fonts" / "ttf"
    try:
        pdfmetrics.registerFont(TTFont(_FONT_REGULAR, str(font_dir / "DejaVuSans.ttf")))
        pdfmetrics.registerFont(TTFont(_FONT_BOLD, str(font_dir / "DejaVuSans-Bold.ttf")))
        # <b> etiketinin Paragraph içinde doğru kalın yüzü seçebilmesi için aile kaydı.
        pdfmetrics.registerFontFamily(_FONT_REGULAR, normal=_FONT_REGULAR, bold=_FONT_BOLD)
    except (OSError, TTFError) as exc:
        logger.warning(
            "DejaVu Sans yazı tipi kaydedilemedi (%s). PDF, Türkçe karakterleri "
            "eksik gösterebilen Helvetica ile üretilecek.",
            exc,
        )
        _fonts_ready = False
        return _FALLBACK_FONT_REGULAR, _FALLBACK_FONT_BOLD

    _fonts_ready = True
    return _FONT_REGULAR, _FONT_BOLD


def esc(value: Any) -> str:
    """Değeri Paragraph'ın mini-XML'i için güvenli metne çevirir.

    Paragraph içeriği işaretleme olarak ayrıştırılır; kaçırılmayan bir "&" ya
    da "<" tüm belgenin üretimini bozar. Kanıt alanları ve alan adları dış
    kaynaklıdır (capture'dan gelir), dolayısıyla güvenilmez girdi sayılmalıdır.
    """
    if value is None:
        return ""
    return escape(str(value))


def build_styles(regular: str, bold: str) -> dict[str, ParagraphStyle]:
    """Belgede kullanılan paragraf stillerini üretir.

    `getSampleStyleSheet()` yerine elle tanımlanıyor: hazır stiller
    Helvetica'ya sabitlenmiş durumda ve Türkçe karakter sorununu geri
    getirirdi (bkz. yazı tipi bölümü).
    """
    return {
        "title": ParagraphStyle(
            "title", fontName=bold, fontSize=18, leading=22, spaceAfter=2,
            textColor=colors.HexColor("#0f172a"),
        ),
        "subtitle": ParagraphStyle(
            "subtitle", fontName=regular, fontSize=10, leading=13,
            textColor=colors.HexColor("#475569"), spaceAfter=10,
        ),
        "heading": ParagraphStyle(
            "heading", fontName=bold, fontSize=12.5, leading=16, spaceBefore=12,
            spaceAfter=5, textColor=colors.HexColor("#1e3a8a"),
        ),
        "body": ParagraphStyle(
            "body", fontName=regular, fontSize=9, leading=12,
            textColor=colors.HexColor("#0f172a"),
        ),
        "muted": ParagraphStyle(
            "muted", fontName=regular, fontSize=8, leading=10.5,
            textColor=colors.HexColor("#475569"),
        ),
        "cell": ParagraphStyle(
            "cell", fontName=regular, fontSize=7.5, leading=9.5,
            textColor=colors.HexColor("#0f172a"),
        ),
        "cell_bold": ParagraphStyle(
            "cell_bold", fontName=bold, fontSize=7.5, leading=9.5,
            textColor=colors.HexColor("#0f172a"),
        ),
        # Koyu başlık şeridi için. TableStyle'daki TEXTCOLOR, Paragraph
        # hücrelerini ETKİLEMEZ; başlıklar lacivert üstüne siyah basılıyordu.
        "cell_header": ParagraphStyle(
            "cell_header", fontName=bold, fontSize=7.5, leading=9.5, textColor=colors.white,
        ),
    }


def key_value_table(
    rows: list[tuple[str, str]],
    styles: dict[str, ParagraphStyle],
    width: float,
    pre_escaped: bool = False,
    label_width: float = 45 * mm,
) -> Table:
    """İki sütunlu "alan / değer" tablosu üretir.

    Args:
        pre_escaped: Değerler zaten kaçırılmış ve <font> gibi işaretleme
            içeriyorsa True. Varsayılan False'ta değer kaçırılır -- dış
            kaynaklı metinlerin işaretleme olarak yorumlanmaması için.
    """
    table = Table(
        [
            [
                Paragraph(f"<b>{esc(label)}</b>", styles["cell"]),
                Paragraph(value if pre_escaped else esc(value), styles["cell"]),
            ]
            for label, value in rows
        ],
        colWidths=[label_width, width - label_width],
    )
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ]
        )
    )
    return table


# ReportLab'in gerçek hücre dolgusu 6+6 = 12pt'dir; 16 bunun üstünde küçük
# bir emniyet payı bırakır. 14 denenmişti ve yetmiyordu: yalnızca 2pt pay
# kalıyor, yazı tipi metrikleriyle satır kırma arasındaki yuvarlama farkı
# bunu yiyip metni yine kırıyordu.
_CELL_PADDING: Final[float] = 16.0


def longest_word_width(column: Sequence[str], styles: dict[str, ParagraphStyle]) -> float:
    """Adres ve JA4 gibi bölünemeyen metin satır ortasından kırılmasın diye gereken genişlik."""
    style = styles["cell_bold"]
    words = [word for value in column for word in value.split()]
    widest = max(pdfmetrics.stringWidth(word, style.fontName, style.fontSize) for word in words)
    return min(widest, 60 * mm) + _CELL_PADDING


def measured_column_width(
    values: list[str],
    style: ParagraphStyle,
    header: str,
    header_style: ParagraphStyle,
    available_width: float,
    *,
    max_ratio: float,
) -> float:
    """Bölünemez metinleri tek satırda taşıyacak sütun genişliğini ölçer.

    ÖLÇÜM YAZI TİPİ, BASIM YAZI TİPİYLE AYNI OLMALI: hücre içeriği `<b>`
    ile basılıyorsa normal yüzle ölçmek sütunu dar bırakır. Kalın yüz
    %6-12 daha geniştir ve bu fark tam da bölünmeye yol açar -- ölçüldü:
    "CRITICAL" normalde 34,00pt, kalın 38,06pt; normalle ölçülen sütunun
    içerik alanı 36,00pt olduğu için etiket "CRITICA" + "L" diye
    kırılıyordu. Başlık satırı da ölçüme dahildir; aksi halde yalnızca
    kısa değerler içeren bir tabloda ("LOW") sütun, "Önem" başlığının
    kendisinden dar kalıyor ve başlık kırılıyordu.

    `max_ratio` bir emniyet sübabıdır: beklenmedik biçimde uzun bir değer
    (ör. bir gün 60 karakterlik bir kural kimliği) tabloyu tek sütunun
    ezmesine yol açmasın. Sınıra dayanıldığında ReportLab yine kırar --
    ama bu, tablonun tamamen bozulmasından iyidir.
    """
    widths = [
        pdfmetrics.stringWidth(value, style.fontName, style.fontSize) for value in values
    ]
    widths.append(
        pdfmetrics.stringWidth(header, header_style.fontName, header_style.fontSize)
    )
    return min(max(widths) + _CELL_PADDING, available_width * max_ratio)


def data_table_style() -> TableStyle:
    """Bulgu/TI tabloları için ortak stil (başlık şeridi + zebra satırlar)."""
    return TableStyle(
        [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ]
    )


def scaled_image(png_bytes: bytes, max_width: float) -> Image:
    """PNG baytlarını sayfa genişliğine oranını koruyarak ölçeklenmiş Image'a çevirir.

    Ölçü için ayrı bir tampon kullanılır: ImageReader tamponu sonuna kadar
    okur, aynı tampon Image'a verilirse boş görünür.
    """
    natural_width, natural_height = ImageReader(io.BytesIO(png_bytes)).getSize()
    scale = max_width / natural_width
    height = natural_height * scale

    max_height = _MAX_CHART_HEIGHT_MM * mm
    if height > max_height:
        scale *= max_height / height

    return Image(
        io.BytesIO(png_bytes),
        width=natural_width * scale,
        height=natural_height * scale,
        # lazy=0: görsel hemen belleğe okunur. Varsayılan gecikmeli okumada
        # ReportLab dosyayı build() sırasında yeniden açmaya çalışır; BytesIO
        # tamponunda bu başarısız olur.
        lazy=0,
    )


def numbered_canvas_factory(font_name: str) -> type:
    """"Sayfa X / Y" altbilgisi basan bir Canvas sınıfı üretir.

    Toplam sayfa sayısı ancak belge tamamen dizildikten sonra bilinebilir; bu
    yüzden sayfalar önce bellekte biriktirilir, sayfa sayısı kesinleştikten
    sonra altbilgi basılarak yazılır (ReportLab'in bilinen iki geçişli deseni).
    """

    class _NumberedCanvas(pdf_canvas.Canvas):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._saved_pages: list[dict[str, Any]] = []

        def showPage(self) -> None:  # noqa: N802 - ReportLab API adı
            self._saved_pages.append(dict(self.__dict__))
            self._startPage()

        def save(self) -> None:
            total_pages = len(self._saved_pages)
            for state in self._saved_pages:
                self.__dict__.update(state)
                self._draw_footer(total_pages)
                super().showPage()
            super().save()

        def _draw_footer(self, total_pages: int) -> None:
            self.setFont(font_name, 7.5)
            self.setFillColorRGB(0.42, 0.45, 0.50)
            self.drawRightString(
                A4[0] - PAGE_MARGIN * mm,
                10 * mm,
                f"Sayfa {self._pageNumber} / {total_pages}",
            )
            self.drawString(
                PAGE_MARGIN * mm,
                10 * mm,
                "Automated PCAP Forensic Analysis Tool — otomatik üretilmiş adli belge",
            )

    return _NumberedCanvas
