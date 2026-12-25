"""
Proje yapılandırma ayarları ve sabit değerler.

Bu modülü içe aktarmanın yan etkisi yoktur. Daha önce import sırasında klasör
açıyordu; modülü yalnızca okumak isteyen bir araç ya da salt okunur bir kurulum
bu yüzden hata alıyordu. Klasörü, içine yazan kod açar.

Değerler konularına göre alt modüllerdedir ama her yerde `config.AD` diye okunur ve
yalnız burada değiştirilir: alt modüldeki asıl değeri değiştirmek kuralları ETKİLEMEZ.
"""
from pathlib import Path
from typing import Any

from config.capture import *
from config.dns import *
from config.intel import *
from config.labels import REPORTED_SETTINGS
from config.services import *
from config.traffic import *
from config.web import *

BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLES_DIR = BASE_DIR / "samples"
REPORTS_DIR = BASE_DIR / "reports"
TEMPLATES_DIR = BASE_DIR / "templates"
LOGS_DIR = BASE_DIR / "logs"

# Tek sürüm kaynağı. Daha önce üç ayrı yerde üç FARKLI değer vardı
# (main.py banner "1.1.0-refactored", pyproject.toml "1.2.0",
# reporter.py "1.2.0-forensic"); rapordaki "Araç Sürümü" alanı adli bir
# belgede yer aldığı için hangi sürümün üretildiği tek bir yerden
# okunabilmelidir.
TOOL_VERSION = "1.5.0"

# ==========================
# General Statistics
# ==========================

TOP_N_TALKERS = 10
TOP_N_IPS = 10
TOP_N_PORTS = 10
TOP_N_CONNECTIONS = 20
TOP_N_TLS_SITES = 20

# Rapor dosya adı reporter.py tarafından kaynak capture'ın adından türetilir
# (`<stem>_<özet>_report.html`), bu yüzden burada sabit bir rapor adı tutulmaz.
DEFAULT_LOG_NAME = "analysis.log"


def current_settings() -> dict[str, Any]:
    """Sonucu belirleyen ayarların ŞU ANKİ değerlerini döndürür (ad -> değer)."""
    values = {name: globals()[name] for name in REPORTED_SETTINGS}
    # Kümelerin sırası çalıştırmadan çalıştırmaya değişir; rapor değişmemeli.
    return {
        name: sorted(value) if isinstance(value, frozenset) else value for name, value in values.items()
    }


_DEFAULT_SETTINGS: dict[str, Any] = current_settings()


def changed_settings(settings: dict[str, Any]) -> dict[str, Any]:
    """Verilen ayarlardan varsayılanı değiştirilmiş olanlar (ad -> VARSAYILAN değer)."""
    return {name: _DEFAULT_SETTINGS[name] for name, value in settings.items() if value != _DEFAULT_SETTINGS[name]}


def setting_label(name: str) -> str:
    """Ayarın raporda görünen Türkçe açıklaması."""
    return REPORTED_SETTINGS.get(name, name)
