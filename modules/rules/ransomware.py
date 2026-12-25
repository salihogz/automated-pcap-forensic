# modules/rules/ransomware.py
"""Dosya paylaşımında fidye yazılımı kuralı: SEC-RANSOMWARE-SMB-001."""
import logging
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Final

import config
from modules.app_layer.smb import SmbCommand, SmbMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.windows import slide_distinct_windows

logger = logging.getLogger(__name__)

_SMB_PORTS: Final[frozenset[int]] = frozenset({139, 445})
_SAMPLE_SIZE: Final[int] = 10
_MAX_EXTENSION_LENGTH: Final[int] = 40
_OPEN_EXISTING: Final[int] = 1

_DOCUMENT_EXTENSIONS: Final[frozenset[str]] = frozenset({
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "txt", "rtf", "csv", "odt", "ods", "jpg",
    "jpeg", "png", "gif", "bmp", "tif", "tiff", "psd", "dwg", "mp3", "mp4", "avi", "mov", "zip", "rar", "7z", "sql",
    "mdb", "accdb", "mdf", "bak", "pst", "ost", "vmdk", "vhd", "vhdx", "xml", "json", "html", "db",
})
# Belge uzantısının arkasına olağan işlerin eklediği uzantılar: yedek, sıkıştırma, yarım indirme, imza.
_HARMLESS_EXTENSIONS: Final[frozenset[str]] = _DOCUMENT_EXTENSIONS | {
    "tmp", "temp", "old", "orig", "new", "gz", "bz2", "xz", "zst", "part", "partial", "crdownload", "download",
    "lnk", "lock", "log", "md5", "sha1", "sha256", "sig", "asc", "p7s", "p7m", "gpg", "swp", "filepart",
}
# Olağan ek uzantılar da fidye yazılımının seçimi olabilir (`.lock`). Belge uzantısına çevirmek ise dönüştürmedir.
_COMMON_SUFFIXES: Final[frozenset[str]] = _HARMLESS_EXTENSIONS - _DOCUMENT_EXTENSIONS
# Sıkıştırma, indirme ve imza araçlarının her gün toplu bıraktığı ekler; belge ayrıca değiştirilmediyse iz değildir.
_ROUTINE_SUFFIXES: Final[frozenset[str]] = _COMMON_SUFFIXES - {"tmp", "temp", "old", "orig", "new", "lock"}
_VERSION: Final = re.compile(r"v?\d[\d_-]*")
_NOTE_EXTENSIONS: Final[frozenset[str]] = frozenset({"txt", "html", "htm", "hta", "rtf"})


@dataclass(slots=True)
class _FileEvent:
    """Bir istemcinin paylaşımdaki tek dosya işlemi."""

    epoch_time: float
    server: str
    path: str
    extension: str  # belge uzantısının ARKASINA eklenmiş, tanınmayan son uzantı; yoksa boş
    is_new: bool
    overwrites: bool
    failed: bool = False
    is_rename: bool = False
    replaced: str = ""  # yeniden adlandırmada belge uzantısı kalmamış adın tanınmayan uzantısı

    @property
    def file(self) -> tuple[str, str]:
        return self.server, self.path


def _added_extension(path: str) -> str:
    """`rapor.docx.kilit` için `kilit`; belge uzantısı yoksa ya da eklenen olağansa boş.

    Yalnız çift uzantı aranır. Eşitleme araçları geçici adı gerçek ada çevirirken tek
    uzantılı yüzlerce yeniden adlandırma yapar ve onlar saldırı gibi görünürdü.
    """
    parts = path.rsplit("/", 1)[-1].lower().split(".")
    extension = parts[-1]
    if not extension or extension in _HARMLESS_EXTENSIONS:
        return ""
    return extension[:_MAX_EXTENSION_LENGTH] if _DOCUMENT_EXTENSIONS.intersection(parts[1:-1]) else ""


def _replaced_extension(path: str) -> str:
    """`rapor.kilit` için `kilit`; ad belge uzantısı taşıyorsa ya da uzantı olağansa boş."""
    parts = path.rsplit("/", 1)[-1].lower().split(".")
    if len(parts) < 2 or not parts[-1] or parts[-1] in _HARMLESS_EXTENSIONS or _DOCUMENT_EXTENSIONS & set(parts[1:]):
        return ""
    return parts[-1][:_MAX_EXTENSION_LENGTH]


def _read_event(command: SmbCommand, packet: PacketInfo) -> _FileEvent | None:
    """İstekteki dosya değişikliği; okuma, klasör ya da adı bilinmeyen dosyada None."""
    is_rename = command.name == "RENAME"
    if not command.path or not (is_rename or (command.name == "CREATE" and command.writes)) or command.is_directory:
        return None
    overwrites = not is_rename and command.disposition == _OPEN_EXISTING
    return _FileEvent(
        packet.epoch_time, packet.dst_ip, command.path,
        extension="" if overwrites else _added_extension(command.path), is_new=not overwrites, overwrites=overwrites,
        is_rename=is_rename, replaced=_replaced_extension(command.path) if is_rename else "",
    )


def _collect_events(ctx: DetectionContext) -> dict[str, list[_FileEvent]]:
    """İstemci -> paylaşımlardaki dosya değişiklikleri; reddedilenler hariç, zaman sırasında."""
    events: dict[str, list[_FileEvent]] = defaultdict(list)
    pending: dict[tuple[str, int | None, str, int], _FileEvent] = {}
    for packet in ctx.messages(SmbMessage):
        for command in packet.app.commands:
            if command.is_response:
                key = (packet.dst_ip, packet.dst_port, packet.src_ip, command.message_id)
                # Yanıtı görülmeyen işlem sayılır (tek yönlü kayıt), reddedilen sayılmaz.
                if command.failed and packet.src_port in _SMB_PORTS and (event := pending.pop(key, None)):
                    event.failed = True
            elif packet.dst_port in _SMB_PORTS:
                key = (packet.src_ip, packet.src_port, packet.dst_ip, command.message_id)
                pending.pop(key, None)
                if event := _read_event(command, packet):
                    pending[key] = event
                    events[packet.src_ip].append(event)
    return {client: [event for event in found if not event.failed] for client, found in events.items()}


def _in_windows(events: list[_FileEvent], threshold: int) -> list[_FileEvent]:
    """Eşiği aşan bütün pencerelerdeki olaylar; saatlerce süren şifreleme tek listede toplanır."""
    matched: list[_FileEvent] = []
    for left, right, _ in slide_distinct_windows(
        events, config.RANSOMWARE_TIME_WINDOW_SECONDS, threshold, lambda event: event.file
    ):
        matched.extend(events[left:right])
    return matched


def _find_disguised(events: list[_FileEvent]) -> list[_FileEvent]:
    """Ortak bir EK uzantı bırakmayan şifreleme: her dosyaya başka uzantı ya da belge uzantısının yerine yenisi.

    İkisi de tek başına daha zayıf izdir. Sürüm ya da tarih (`yedek.sql.12`, `.v3`) sayılmaz; yerine
    konan uzantı ise ancak aynı istemci o sırada belgeleri yazma izniyle açtıysa sayılır.
    """
    threshold = config.RANSOMWARE_RENAME_THRESHOLD
    scattered = [
        event for event in events
        # rsync geçici dosyayı `.rapor.docx.aB3xZ9` diye adlandırır; başka araçlar da rastgele ekle
        # YENİ dosya açar. Şifreleyen yazılım ise var olan dosyayı yeniden adlandırır.
        if event.is_rename and event.extension and _VERSION.fullmatch(event.extension) is None
        and not event.path.rpartition("/")[2].startswith(".")
    ]
    if matched := _in_windows(scattered, threshold):
        return matched
    by_extension: dict[str, list[_FileEvent]] = defaultdict(list)
    for event in events:
        if event.replaced:
            by_extension[event.replaced].append(event)
    for found in by_extension.values():
        if not (matched := _in_windows(found, threshold)):
            continue
        start = matched[0].epoch_time - config.RANSOMWARE_TIME_WINDOW_SECONDS
        documents = {
            event.file for event in events
            if event.overwrites and start <= event.epoch_time <= matched[-1].epoch_time
            and event.path.rpartition(".")[2].lower() in _DOCUMENT_EXTENSIONS
        }
        if len(documents) >= threshold:
            return matched
    return []


def _find_common_suffix(events: list[_FileEvent]) -> tuple[list[_FileEvent], str, bool]:
    """`.lock`, `.old` gibi olağan bir ek alan belgeler: (olaylar, uzantı, içerikleri de değişti mi).

    Yedekleyen araç eski dosyayı `.old` yapar ama önce onu yazma izniyle AÇMAZ; şifreleyen açar.
    """
    by_suffix: dict[str, list[_FileEvent]] = defaultdict(list)
    for event in events:
        parts = event.path.rpartition("/")[2].lower().split(".")
        if event.is_rename and parts[-1] in _COMMON_SUFFIXES and _DOCUMENT_EXTENSIONS.intersection(parts[1:-1]):
            by_suffix[parts[-1]].append(event)
    best: tuple[list[_FileEvent], str, bool] = [], "", False
    for suffix, found in by_suffix.items():
        if not (matched := _in_windows(found, config.RANSOMWARE_RENAME_THRESHOLD)):
            continue
        opened = {event.file for event in events if event.overwrites}
        changed = {event.file for event in matched if (event.server, event.path.rpartition(".")[0]) in opened}
        if len(changed) >= config.RANSOMWARE_RENAME_THRESHOLD:
            return matched, suffix, True
        if suffix not in _ROUTINE_SUFFIXES:
            best = matched, suffix, False
    return best


def _note_names(events: list[_FileEvent]) -> list[str]:
    """Birçok klasöre aynı adla bırakılan metin dosyaları (olası fidye notu)."""
    folders: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for event in events:
        folder, _, leaf = event.path.rpartition("/")
        if event.is_new and leaf.rpartition(".")[2].lower() in _NOTE_EXTENSIONS:
            folders[leaf].add((event.server, folder))
    return sorted(name for name, found in folders.items() if len(found) >= config.RANSOMWARE_NOTE_FOLDER_THRESHOLD)


def _build_finding(
    client: str, matched: list[_FileEvent], extensions: list[str], events: list[_FileEvent], disguised: list[str],
    common: str = "", severity: ThreatSeverity = ThreatSeverity.MEDIUM,
) -> ThreatFinding:
    files = {event.file for event in matched}
    servers = sorted({event.server for event in matched})
    first_seen, last_seen = matched[0].epoch_time, matched[-1].epoch_time
    if extensions:
        action = (
            f"{len(files)} dosyayı belge uzantısının arkasına .{extensions[0]} eklenmiş adla yazdı ya da yeniden "
            "adlandırdı. Bu, dosyaları şifreleyen bir fidye yazılımının tipik izidir; toplu şifreleme yapan "
            "kurumsal bir araç da benzer iz bırakabilir."
        )
    elif disguised:
        action = (
            f"{len(files)} belgeyi tanınmayan uzantılara (.{', .'.join(disguised[:3])}) çevirdi. Dosyaları şifreleyip "
            "adını gizleyen bir fidye yazılımı olabilir; toplu dönüştürme araçları da benzer iz bırakır."
        )
    elif common:
        action = (
            f"{len(files)} belgeyi sonuna .{common} ekleyerek yeniden adlandırdı"
            + (", aynı belgeleri önce yazma izniyle açtı. " if severity == ThreatSeverity.MEDIUM else ". ")
            + "Şifrelediği dosyaları olağan bir uzantıyla gizleyen bir fidye yazılımı olabilir; toplu yedekleme ve "
            "arşivleme de benzer iz bırakır."
        )
    else:
        action = (
            f"var olan {len(files)} dosyayı kısa sürede yazma izniyle açtı. Dosyalarını yerinde şifreleyen bir "
            "fidye yazılımı olabilir; eşitleme, toplu dönüştürme ve etiketleme araçları da aynı izi bırakır."
        )
    return ThreatFinding(
        rule_id="SEC-RANSOMWARE-SMB-001",
        title="Dosya Paylaşımında Fidye Yazılımı Şüphesi",
        severity=ThreatSeverity.HIGH if extensions else severity,
        description=f"{client} adresi paylaşımdaki {action}",
        evidence={
            "affected_file_count": len(files),
            "added_extensions": (extensions or disguised or [common] * bool(common))[:_SAMPLE_SIZE],
            "ransom_note_names": _note_names([e for e in events if e.epoch_time >= first_seen])[:_SAMPLE_SIZE],
            "sampled_files": sorted({event.path for event in matched})[:_SAMPLE_SIZE],
            "sampled_hosts": servers[:_SAMPLE_SIZE],
            "time_window_seconds": config.RANSOMWARE_TIME_WINDOW_SECONDS,
            "first_seen_epoch": first_seen,
            "last_seen_epoch": last_seen,
        },
        source=client,
        destination=servers[0] if len(servers) == 1 else None,
        timestamp=first_seen,
    )


def detect_smb_ransomware(ctx: DetectionContext) -> list[ThreatFinding]:
    """Paylaşımdaki dosyaları toplu biçimde yeniden adlandıran ya da yerinde değiştiren istemciyi bulur.

    Güçlü iz, çok sayıda belgenin AYNI tanınmayan uzantıyı almasıdır (HIGH). Yalnız çok
    dosya yazmak eşitleme ve dönüştürme araçlarının da işidir (MEDIUM). Yeni dosya
    oluşturmak hiç sayılmaz: yedekleme ve kopyalama tam olarak budur.
    """
    logger.info("Paylaşımda fidye yazılımı kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    for client, events in _collect_events(ctx).items():
        by_extension: dict[str, list[_FileEvent]] = defaultdict(list)
        for event in events:
            if event.extension:
                by_extension[event.extension].append(event)
        groups = {
            extension: matched for extension, found in by_extension.items()
            if (matched := _in_windows(found, config.RANSOMWARE_RENAME_THRESHOLD))
        }
        disguised: dict[str, None] = {}
        common, severity = "", ThreatSeverity.MEDIUM
        if groups:
            matched = sorted((e for found in groups.values() for e in found), key=lambda e: e.epoch_time)
            extensions = sorted(groups, key=lambda extension: (-len(groups[extension]), extension))
        else:
            matched = _find_disguised(events)
            disguised = {event.extension or event.replaced: None for event in matched}
            extensions = []
            if not matched:
                renamed, common, is_changed = _find_common_suffix(events)
                written = _in_windows([e for e in events if e.overwrites], config.RANSOMWARE_OVERWRITE_THRESHOLD)
                matched = renamed or written
                # Yüzlerce dosyayı yerinde değiştiren istemci, yanında yirmi `.old` bıraktı diye LOW'a inmez.
                if written and not is_changed:
                    matched, common = written, ""
                elif not is_changed:
                    severity = ThreatSeverity.LOW
        if matched:
            findings.append(_build_finding(client, matched, extensions, events, list(disguised), common, severity))

    logger.info("Paylaşımda fidye yazılımı kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
