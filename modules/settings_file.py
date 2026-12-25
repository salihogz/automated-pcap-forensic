# modules/settings_file.py
"""
Automated PCAP Forensic Analysis Tool - Eşikleri ayar dosyasından okuma (`--config dosya.toml`).

Yalnız rapora yazılan ayarlar değiştirilebilir (`config.current_settings`); böylece
değiştirilmiş hiçbir değer raporda görünmeden kalamaz.

Yanlış bir satır yok sayılmaz, çalışmayı DURDURUR: adı yanlış yazılmış bir eşik sessizce
varsayılanda kalsaydı analist, ayarladığını sandığı kuralın sonucuna güvenirdi.
"""
import math
import tomllib
from pathlib import Path
from typing import Any, Final

import config

_MAX_FILE_BYTES: Final[int] = 1024 * 1024
_MAX_NUMBER: Final[int] = 10**12
_MAX_PORT: Final[int] = 65535
_MAX_ENTROPY: Final[int] = 8  # bir baytın taşıyabileceği en çok bilgi
_MAX_SHOWN: Final[int] = 60
_TYPE_NAMES: Final[dict[type, str]] = {int: "tam sayı", float: "sayı", str: "metin"}
_TLS_VERSIONS: Final[frozenset[str]] = frozenset({"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"})
# (küçük, büyük): ters verilirse kural hiçbir zaman çalışmaz.
_ORDERED_PAIRS: Final[tuple[tuple[str, str], ...]] = (
    ("TRACEROUTE_UDP_FIRST_PORT", "TRACEROUTE_UDP_LAST_PORT"),
    ("SSH_ATTEMPT_MIN_SENT_BYTES", "SSH_ATTEMPT_MAX_SENT_BYTES"),
)


class SettingsError(ValueError):
    """Ayar dosyası okunamadı ya da içindeki bir değer geçersiz."""


def _show(value: object) -> str:
    try:
        text = repr(value)
    except ValueError:  # Python çok uzun tam sayıyı onluk yazmayı reddeder
        return "çok büyük bir sayı"
    return text if len(text) <= _MAX_SHOWN else f"{text[:_MAX_SHOWN]}..."


def _check_number(name: str, value: int | float) -> None:
    if not 0 < value < math.inf:  # NaN da buraya düşer
        raise SettingsError(f"{name}: sıfırdan büyük bir sayı olmalı, verilen {_show(value)}")
    if "_PORT_MIN" in name or name.endswith(("_PORT", "_PORTS")):
        limit = _MAX_PORT
    elif isinstance(getattr(config, name), float):
        limit = _MAX_ENTROPY if "ENTROPY" in name else 1
    else:
        limit = _MAX_NUMBER
    if value > limit:
        raise SettingsError(f"{name}: en çok {limit} olabilir, verilen {_show(value)}")


def _check_text(name: str, value: str) -> None:
    if name.endswith("_QTYPES"):
        allowed, expected = value in config.DNS_QTYPE_MAP.values(), "bilinen bir DNS kayıt türü (ör. TXT)"
    elif name.endswith("_VERSION"):
        allowed, expected = value in _TLS_VERSIONS, f"şunlardan biri: {', '.join(sorted(_TLS_VERSIONS))}"
    else:
        # Kurallar adları küçük harfle ve etiket sınırında karşılaştırır; başka yazım hiç eşleşmezdi.
        labels = value.split(".")
        allowed = value == value.lower() and all(label and not set(label) & set(" /:*") for label in labels)
        expected = "küçük harfli, başında nokta olmayan bir alan adı"
    if not allowed:
        raise SettingsError(f"{name}: {_show(value)} geçersiz; beklenen {expected}")


def _convert_item(name: str, value: object, kind: type) -> Any:
    """Tek bir değeri denetler. TOML'da `3`, ondalıklı bir ayar için de yazılabilir."""
    is_number = type(value) in (int, float) and (type(value) is kind or kind is float)
    if not is_number and type(value) is not kind:  # `true` bir tam sayı değildir
        raise SettingsError(f"{name}: {_TYPE_NAMES[kind]} olmalı, verilen {_show(value)}")
    if kind is str:
        _check_text(name, value)
        return value
    _check_number(name, value)
    return kind(value)


def _convert(name: str, value: object) -> Any:
    default = getattr(config, name)
    if not isinstance(default, (tuple, frozenset)):
        return _convert_item(name, value, type(default))
    if not isinstance(value, list) or not value:
        raise SettingsError(f"{name}: boş olmayan bir liste olmalı, verilen {_show(value)}")
    kind = type(next(iter(default)))
    return type(default)(_convert_item(name, item, kind) for item in value)


def read_settings(path: Path) -> dict[str, Any]:
    """Dosyadaki ayarları denetleyip döndürür; hiçbir şeyi değiştirmez.

    Raises:
        SettingsError: Dosya okunamıyor, TOML değil ya da bir ayar geçersiz.
    """
    try:
        # Yazanı olmayan bir boru (FIFO) süresiz bekletirdi.
        if path.exists() and not path.is_file():
            raise SettingsError(f"Ayar dosyası okunamadı, sıradan bir dosya değil: {path}")
        with path.open("rb") as file:
            raw = file.read(_MAX_FILE_BYTES + 1)
        if len(raw) > _MAX_FILE_BYTES:
            raise SettingsError(f"Ayar dosyası çok büyük: {path}")
        document = tomllib.loads(raw.decode("utf-8-sig"))
    except SettingsError:
        raise
    except OSError as error:
        raise SettingsError(f"Ayar dosyası okunamadı: {path} ({error.strerror})") from error
    except (ValueError, RecursionError) as error:
        raise SettingsError(f"Ayar dosyası geçerli bir TOML değil: {path} ({error})") from error

    known = config.current_settings()
    settings = {}
    for name, value in document.items():
        if name not in known:
            raise SettingsError(
                f"Bilinmeyen ayar: {_show(name)}. Kullanılabilir adlar JSON ve CSV çıktısında (settings) yazar."
            )
        settings[name] = _convert(name, value)
    merged = known | settings
    for low, high in _ORDERED_PAIRS:
        if merged[low] > merged[high]:
            raise SettingsError(f"{low} ({merged[low]}), {high} ({merged[high]}) değerinden büyük olamaz")
    return settings


def apply_settings(settings: dict[str, Any]) -> None:
    """Denetlenmiş ayarları bütün kuralların okuduğu `config` modülüne yazar."""
    for name, value in settings.items():
        setattr(config, name, value)
