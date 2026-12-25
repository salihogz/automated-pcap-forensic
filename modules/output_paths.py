# modules/output_paths.py
"""
Automated PCAP Forensic Analysis Tool - Çıktı dizini ve dosya adı çözümleme.

Bir capture'ın ürettiği TÜM adli çıktılar (HTML raporu, JSON/CSV/PDF
export'ları) aynı klasörde toplanmalıdır; analist tek bir capture'ın
delillerini tek yerde bulmalıdır. Kural bu yüzden tek bir yerde tanımlıdır:
hem `reporter.py` hem `modules/exporters/` bu fonksiyonu çağırır.

Daha önce bu kural yalnızca `Reporter.generate()` içinde gömülüydü. Export
katmanı eklenirken kopyalansaydı, ikisinden birinin değişmesi durumunda aynı
capture'ın HTML raporu ile JSON çıktısı FARKLI klasörlere düşerdi -- projede
daha önce `TOOL_VERSION`'ın üç ayrı yere kopyalanıp birbirinden sapmasıyla
aynı hata sınıfı (bkz. config.TOOL_VERSION).
"""
import hashlib
import logging
from pathlib import Path
from typing import Final

import config
from modules.app_layer.http import escape_text

logger = logging.getLogger(__name__)

# Kaynak capture'ın üst klasör adı bu kümedeyse çıktılar aynı adlı alt
# klasöre yazılır (samples/malicious/x.pcapng -> reports/malicious/).
_CATEGORY_DIR_NAMES: Final[frozenset[str]] = frozenset({"clean", "malicious"})

# Tanınmayan bir klasörden gelen capture için varsayılan. "clean" seçilmesi
# bir HÜKÜM DEĞİLDİR (dosyanın temiz olduğu iddia edilmiyor); yalnızca
# sınıflandırılmamış çıktıların gideceği varsayılan kovadır -- gerçek risk
# değerlendirmesi raporun kendi risk özetinde yer alır.
_DEFAULT_CATEGORY_DIR: Final[str] = "clean"


def resolve_output_dir(source_file: Path) -> Path:
    """Bir capture'ın çıktılarının yazılacağı dizini döndürür.

    `config.REPORTS_DIR` bilinçli olarak çağrı anında okunur, modül import
    edildiğinde değil: testler bu niteliği monkeypatch ederek çıktıları geçici
    bir dizine yönlendiriyor (bkz. tests/test_reporter.py::isolated_reports_dir).
    Import anında sabitlenseydi testler proje ağacına yazmaya devam ederdi.
    """
    parent_folder_name = source_file.parent.name.lower()
    category = parent_folder_name if parent_folder_name in _CATEGORY_DIR_NAMES else _DEFAULT_CATEGORY_DIR
    return config.REPORTS_DIR / category


# Dosya adına eklenen SHA-256 öneki. 8 hane (32 bit) aynı adlı birkaç kaydı
# ayırmaya fazlasıyla yeter; tam özet raporun içindedir.
_DIGEST_PREFIX_LENGTH: Final[int] = 8


# Linux dosya adını 255 baytla sınırlar; kalanı özet, biçim adı ve uzantı içindir.
_MAX_STEM_BYTES: Final[int] = 180


def _safe_stem(stem: str) -> str:
    """Çıktı adında kullanılabilen kök: görünmeyen ve kodlanamayan karakter `_` olur, uzun ad kesilir.

    UTF-8 olmayan ya da 240 karakterlik bir adda analiz sonuna kadar çalışıyor, rapor ise
    yazılırken başarısız oluyordu. Özet eki kısalan adları ayırt etmeye yeter.
    """
    printable = "".join(char if char.isprintable() else "_" for char in stem)
    return printable.encode("utf-8")[:_MAX_STEM_BYTES].decode("utf-8", "ignore")


def display_name(source_file: Path) -> str:
    """Kaydın raporda gösterilecek adı; uçbirim kodu ve UTF-8 olmayan bayt kaçışlı yazılır."""
    return escape_text(source_file.name)


def resolve_output_stem(source_file: Path, sha256: str | None) -> str:
    """Bir capture'ın bütün çıktılarının paylaştığı ad kökü: `<ad>_<özet>`.

    Yalnız dosya adı kullanıldığında `olay1/dump.pcap` ile `olay2/dump.pcapng`
    aynı yola yazıyor, ikinci analiz ilkinin raporunu sessizce eziyordu. Ek,
    yalnız çakışınca değil HER ZAMAN konur: aksi halde bir raporun adı, hangi
    kaydın önce analiz edildiğine bağlı olurdu. Aynı kayıt yeniden analiz
    edilince kendi raporunun üzerine yazar.
    """
    # Özet hesaplanamadıysa dosyanın yolu ayırt edici olarak yeterlidir.
    digest = sha256 or hashlib.sha256(str(source_file.resolve()).encode("utf-8", "surrogateescape")).hexdigest()
    return f"{_safe_stem(source_file.stem)}_{digest[:_DIGEST_PREFIX_LENGTH]}"
