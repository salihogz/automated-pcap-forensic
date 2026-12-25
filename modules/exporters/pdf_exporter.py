# modules/exporters/pdf_exporter.py
"""
Automated PCAP Forensic Analysis Tool - PDF export.

HTML raporun bir kopyası DEĞİLDİR; basılmak, imzalanmak ve bir dosyaya
eklenmek üzere tasarlanmış ayrı bir belgedir. Farklar bilinçlidir:

* Sayfa altında "Sayfa X / Y" bulunur. Adli bir belgede sayfa
  numaralandırması, belgenin eksiksiz teslim edildiğinin kanıtıdır;
  toplam sayfa sayısı olmadan bir sayfanın çıkarıldığı anlaşılamaz.
* Bulgular, HTML raporda olduğu gibi GRUPLANMIŞ ve önem sırasına dizilmiş
  hâlde yer alır (aynı `group_recurring_findings` çağrılır). JSON/CSV ham
  veriyi taşır; bu belge insan içindir, aynı tespitin 400 tekrarını 400 satır
  olarak basmak okunabilirliği yok eder.
* Grafikler, HTML raporla AYNI `build_chart_sections()` çağrısından gelir --
  iki çıktının farklı grafikler göstermesi "hangisi eksik?" sorusunu doğurur.
* Renkler HTML'deki koyu tema değerlerinden farklıdır: rapor ekranda koyu
  zeminde okunur, PDF beyaz kâğıtta. Aynı hex değerleri (ör. #22c55e)
  beyaz üzerinde yeterli kontrast vermez.

ReportLab OPSİYONEL bir bağımlılık gibi ele alınır: kurulu değilse yalnızca
PDF biçimi devre dışı kalır ve net bir hata mesajı verilir; HTML/JSON/CSV
çıktıları etkilenmez. ReportLab'e dokunan her şey bu yüzden `pdf_document` ve
`pdf_layout` içindedir: burada kalan tek bir ReportLab adı bile, paket yokken
aracın hiç açılmamasına yol açıyordu.
"""
import logging
from pathlib import Path
from typing import ClassVar

from modules.atomic_write import replace_when_done
from modules.exporters.base import Exporter, ExportError, ExportPayload

logger = logging.getLogger(__name__)

try:
    from reportlab.platypus.doctemplate import LayoutError

    from modules.exporters.pdf_document import write_document

    _REPORTLAB_IMPORT_ERROR: str | None = None
except ImportError as exc:
    _REPORTLAB_IMPORT_ERROR = str(exc)


class PDFExporter(Exporter):
    """Analiz sonucunu basılmaya uygun, sayfa numaralı tek bir PDF'e yazar."""

    name: ClassVar[str] = "pdf"

    def export(self, payload: ExportPayload, output_dir: Path) -> list[Path]:
        if _REPORTLAB_IMPORT_ERROR is not None:
            raise ExportError(
                "PDF export'u için 'reportlab' paketi gerekli, ancak import edilemedi "
                f"({_REPORTLAB_IMPORT_ERROR}). Kurulum: pip install -r requirements.txt"
            )

        self._prepare_output_dir(output_dir)
        output_path = self._target_path(payload, output_dir, "_report.pdf")
        try:
            with replace_when_done(output_path) as temporary:
                write_document(payload, temporary)
        except OSError as exc:
            raise ExportError(f"PDF çıktısı yazılamadı: {output_path} ({exc})") from exc
        except LayoutError as exc:
            raise ExportError(f"PDF sayfa düzeni oluşturulamadı: {exc}") from exc

        logger.info("PDF export'u oluşturuldu: %s", output_path)
        return [output_path]
