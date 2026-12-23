# modules/integrity.py
"""
Automated PCAP Forensic Analysis Tool - Delil dosyasının bütünlük özeti.

HTML raporu ve export katmanı aynı SHA-256 hesabını buradan kullanır.
"""
import hashlib
import logging
from pathlib import Path
from typing import Final

logger = logging.getLogger(__name__)

# Dosya sabit boyutlu parçalar halinde okunur ki büyük capture dosyaları
# (GB mertebesinde) hash hesabı için tek seferde belleğe alınmasın —
# modül genelindeki streaming/memory-friendly ilkeyle tutarlı.
_SHA256_CHUNK_SIZE: Final[int] = 1024 * 1024  # 1 MB


def compute_sha256(file_path: Path) -> str | None:
    """Kaynak PCAP dosyasının SHA256 özetini hesaplar (chain-of-custody).

    Adli bilişimde delil dosyasının bütünlüğünün (analiz sırasında hiç
    değişmediğinin) kanıtlanması standart bir gerekliliktir; rapor bu
    özeti "Chain of Custody" alanında gösterir. Hesaplama başarısız
    olursa (örn. dosya bu adımdan önce taşınmış/silinmişse ya da okuma
    izni yoksa) rapor üretimi bu yüzden durmaz — Fail Soft: sha256 alanı
    None kalır, durum loglanır (bkz. `_format_timestamp_value` ile aynı
    desen: sunum katmanındaki tek bir eksik alan, tüm rapor üretimini
    engellememelidir).
    """
    try:
        digest = hashlib.sha256()
        with file_path.open("rb") as f:
            for chunk in iter(lambda: f.read(_SHA256_CHUNK_SIZE), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError as exc:
        logger.warning("Kaynak dosyanın SHA256 özeti hesaplanamadı: %s", exc)
        return None
