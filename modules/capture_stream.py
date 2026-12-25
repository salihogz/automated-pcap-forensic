# modules/capture_stream.py
"""Automated PCAP Forensic Analysis Tool - Capture dosyasını okuyan ve eksikliği fark eden akış."""
import gzip
import zlib
from pathlib import Path
from typing import IO

# Sıradan bir kaydın sıkıştırma oranı 2-20'dir. Birkaç MB'lık bir gzip bombası belleği doldurup
# süreci hiçbir rapor yazmadan öldürüyordu.
_MAX_EXPANSION = 100
_FREELY_EXPANDED_BYTES = 100 * 1024 * 1024
# Bayt sınırı kayıt SAYISINI sınırlamaz: 200 KB'lık dosya 6,5 milyon boş kayda açılıp 6 dakika
# sürüyordu. Bir kayıt 2-3 okumadır; en tekdüze flood bile sıkışınca kayıt başına birkaç bayt tutar.
_FREE_READS = 600_000
_READS_PER_BYTE = 1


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
        self.expanded_too_much = False
        self._raw = path.open("rb")
        self._stream: IO[bytes] = self._raw
        self._limit: int | None = None
        self._read_limit = self._reads = 0
        # Scapy gzip'i yalnızca kendisine dosya YOLU verildiğinde açar.
        if self._raw.read(2) == b"\x1f\x8b":
            self._stream = gzip.GzipFile(fileobj=self._raw)
            size = path.stat().st_size
            self._limit = max(_FREELY_EXPANDED_BYTES, size * _MAX_EXPANSION)
            self._read_limit = max(_FREE_READS, size * _READS_PER_BYTE)
        self._raw.seek(0)
        self._read_bytes = 0

    def read(self, size: int = -1) -> bytes:
        wanted = size
        if self._limit is not None:
            self._reads += 1
            if self._reads > self._read_limit:
                self.expanded_too_much = True
                return b""
            # Sınır okumadan ÖNCE uygulanır: boyu 3 GB yazan tek kayıt, 3 MB'lık dosyayla belleği dolduruyordu.
            left = max(0, self._limit - self._read_bytes)
            wanted = left + 1 if size < 0 else min(size, left + 1)
        try:
            data = self._stream.read(wanted)
        except (EOFError, zlib.error, gzip.BadGzipFile):  # yarıda kesilmiş ya da bozuk gzip
            self.truncated = True
            return b""
        self._read_bytes += len(data)
        if self._limit is not None and self._read_bytes > self._limit:
            self.expanded_too_much = True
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
