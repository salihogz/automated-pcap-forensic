# modules/atomic_write.py
"""
Automated PCAP Forensic Analysis Tool - çıktıyı bölünmeden yazma.

Disk dolduğunda ya da süreç kesildiğinde doğrudan yazmak, önceki sağlam raporun yerine
yarım bir dosya bırakıyordu. Çıktı önce yanındaki geçici dosyaya yazılır, bitince yerine geçer.
"""
import os
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def replace_when_done(target: Path) -> Iterator[Path]:
    """Yazılacak geçici yolu verir; blok hatasız biterse dosya `target`ın yerine geçer."""
    # Yeniden adlandırma salt okunur dosyanın da üstüne yazardı; kullanıcı onu bilerek korumuş olabilir.
    if target.is_symlink():
        target = target.resolve()
    if target.exists() and not os.access(target, os.W_OK):
        raise PermissionError(f"Dosya salt okunur: '{target}'")
    if target.is_dir():
        raise IsADirectoryError(f"Bu adda bir klasör var: '{target}'")
    temporary = target.with_name(f".{os.urandom(8).hex()}.tmp")
    try:
        yield temporary
        if target.exists():
            shutil.copymode(target, temporary)  # yalnız sahibine açık rapor öyle kalsın
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)


def write_text(target: Path, text: str) -> None:
    """Metni UTF-8 yazar. Tek bir geçersiz karakter bütün raporu engellemesin diye kaçışlanır."""
    with replace_when_done(target) as temporary:
        temporary.write_text(text, encoding="utf-8", errors="backslashreplace")
