# modules/capture_stream.py
"""Automated PCAP Forensic Analysis Tool - Capture dosyasını okuyan ve eksikliği fark eden akış."""
import gzip
import zlib
from pathlib import Path
from typing import IO


class CaptureStream:
    """Capture dosyasını saran ve EKSİK okumayı fark eden salt-okunur akış.

    NEDEN GEREKLİ: Scapy, sonu kesik ya da ortası bozuk bir capture'ı çoğu
    durumda SESSİZCE "dosya bitti" sayar. Analist, delilin yalnızca bir kısmının
    incelendiğini hiçbir yerde göremezdi. Kayıt sınırında olmayan bir dosya
    sonu burada kısa okuma (istenenden az bayt) olarak görünür.
    """

    def __init__(self, path: Path) -> None:
        self.name = str(path)
        self.truncated = False
        self._raw = path.open("rb")
        self._stream: IO[bytes] = self._raw
        # Scapy gzip'i yalnızca kendisine dosya YOLU verildiğinde açar.
        if self._raw.read(2) == b"\x1f\x8b":
            self._stream = gzip.GzipFile(fileobj=self._raw)
        self._raw.seek(0)

    def read(self, size: int = -1) -> bytes:
        try:
            data = self._stream.read(size)
        except (EOFError, zlib.error, gzip.BadGzipFile):  # yarıda kesilmiş ya da bozuk gzip
            self.truncated = True
            return b""
        if 0 < len(data) < size:
            self.truncated = True
        return data

    def has_unread_data(self) -> bool:
        """Okuyucu durduğunda geride veri kaldı mı (dosya ortasında bozuk kayıt)?"""
        return bool(self.read(1))

    def close(self) -> None:
        self._stream.close()
        self._raw.close()
