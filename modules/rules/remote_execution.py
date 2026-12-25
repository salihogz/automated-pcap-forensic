# modules/rules/remote_execution.py
"""SMB üzerinden uzaktan komut çalıştırma kuralı: SEC-REMOTE-EXEC-001."""
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Final

import config
from modules.app_layer.smb import SmbCommand, SmbMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext

logger = logging.getLogger(__name__)

_SMB_PORTS: Final[frozenset[int]] = frozenset({139, 445})
_STATUS_PENDING: Final[int] = 0x103
_SAMPLE_SIZE: Final[int] = 10

# Uzak makinede servis (svcctl) ya da zamanlanmış görev (atsvc) oluşturan borular.
_CONTROL_PIPES: Final[frozenset[str]] = frozenset({"svcctl", "atsvc"})
# PsExec ve benzerlerinin kurbanda çalışan parçası; dosya ve boru adı bununla başlar.
_TOOL_PREFIXES: Final[tuple[str, ...]] = ("psexesvc", "remcom", "paexec", "csexec", "winexesvc")
_EXECUTABLE_SUFFIXES: Final[tuple[str, ...]] = (".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta")
# Impacket smbexec komut çıktısını bu dosyadan okur.
_OUTPUT_PREFIX: Final[str] = "__output"

type _Connection = tuple[str, int | None, str]


@dataclass(frozen=True, slots=True)
class _Signal:
    epoch_time: float
    kind: str  # "control", "tool", "payload"
    name: str


def _is_admin_share(share: str) -> bool:
    """`admin$` ya da `c$` gibi yalnız yöneticinin yazabildiği paylaşım mı?"""
    return share == "admin$" or (len(share) == 2 and share.endswith("$"))


def _classify(command: SmbCommand, share: str) -> str | None:
    """Açılan dosya ya da borunun uzaktan çalıştırmadaki rolü; ilgisizse None.

    Paylaşımı bilinmeyen (bağlanması kayıttan önce olan) açılışta borular yine sayılır;
    dosya yazımı sayılmaz, sıradan bir paylaşıma program kopyalanıyor olabilir.
    """
    leaf = command.path.rsplit("/", 1)[-1].lower()
    if share in ("ipc$", "") and leaf in _CONTROL_PIPES:
        return "control"
    if leaf.startswith(_TOOL_PREFIXES) and (share in ("ipc$", "") or (_is_admin_share(share) and command.writes)):
        return "tool"
    if _is_admin_share(share):
        # Impacket atexec çıktıyı ADMIN$/Temp altındaki rastgele adlı .tmp dosyasından okur.
        is_output = leaf.startswith(_OUTPUT_PREFIX) or (
            share == "admin$" and leaf.endswith(".tmp") and "temp/" in command.path.lower()
        )
        if is_output or (command.writes and leaf.endswith(_EXECUTABLE_SUFFIXES)):
            return "payload"
    return None


def _collect_signals(packets: list[PacketInfo]) -> dict[tuple[str, str], list[_Signal]]:
    """(istemci, sunucu) -> sunucunun KABUL ETTİĞİ şüpheli açılışlar, zaman sırasında.

    Yanıtsız ya da reddedilen istek sayılmaz: yetkisi olmayan bir makinenin denemesi
    komut çalıştırma değildir.
    """
    signals: dict[tuple[str, str], list[_Signal]] = defaultdict(list)
    shares: dict[tuple[_Connection, int], str] = {}
    pending: dict[tuple[_Connection, int], tuple[str, str]] = {}  # istek -> (tür, ad)

    messages = [
        packet for packet in packets
        if isinstance(packet.app, SmbMessage) and packet.epoch_time > 0 and packet.src_ip and packet.dst_ip
    ]
    messages.sort(key=lambda packet: packet.epoch_time)
    for packet in messages:
        for command in packet.app.commands:
            if command.name not in ("TREE_CONNECT", "CREATE"):
                continue
            if command.is_response:
                if packet.src_port not in _SMB_PORTS or command.status == _STATUS_PENDING:
                    continue
                connection = (packet.dst_ip, packet.dst_port, packet.src_ip)
                kind, name = pending.pop((connection, command.message_id), (None, ""))
                if kind is None or command.failed:
                    continue
                if kind == "share":
                    shares[connection, command.tree_id] = name
                else:
                    signals[packet.dst_ip, packet.src_ip].append(_Signal(packet.epoch_time, kind, name))
            elif packet.dst_port in _SMB_PORTS:
                connection = (packet.src_ip, packet.src_port, packet.dst_ip)
                key = (connection, command.message_id)
                # SMB1 numaraları yeniden kullanılır; yanıtsız kalan eski istek yenisiyle karışmasın.
                pending.pop(key, None)
                if command.name == "TREE_CONNECT":
                    pending[key] = ("share", command.path.rsplit("/", 1)[-1].lower())
                elif kind := _classify(command, shares.get((connection, command.tree_id), "")):
                    pending[key] = (kind, command.path)
    return signals


def _match(signals: list[_Signal]) -> list[_Signal]:
    """Uzaktan çalıştırmayı gösteren izler; yoksa boş liste.

    Aracın kendi adı tek başına yeter. Diğerlerinde servis denetimi ile dosya izi aynı
    pencerede bulunmalıdır: ikisi de tek başına olağan yönetim işidir.
    """
    window = config.REMOTE_EXEC_TIME_WINDOW_SECONDS
    matched: dict[int, _Signal] = {}
    last: dict[str, int] = {}
    for index, signal in enumerate(signals):
        if signal.kind == "tool":
            matched[index] = signal
            continue
        last[signal.kind] = index
        other = last.get("payload" if signal.kind == "control" else "control")
        if other is not None and signal.epoch_time - signals[other].epoch_time < window:
            matched[index] = signal
            matched[other] = signals[other]
    return [matched[index] for index in sorted(matched)]


def detect_remote_execution(ctx: DetectionContext) -> list[ThreatFinding]:
    """Yönetici paylaşımı ve servis denetimiyle başka makinede komut çalıştıran istemciyi bulur.

    PsExec, dağıtım ve envanter yazılımları yöneticinin elinde de aynı izi bırakır; bu
    yüzden önem MEDIUM'dur. İstemci başına tek bulgu verilir: yüz makineye yazılım
    dağıtan sunucu yüz satır üretmemelidir.
    """
    logger.info("Uzaktan komut çalıştırma kuralı çalıştırılıyor...")
    clients: dict[str, dict[str, list[_Signal]]] = defaultdict(dict)
    for (client, server), signals in _collect_signals(ctx.app_packets).items():
        if matched := _match(signals):
            clients[client][server] = matched

    findings: list[ThreatFinding] = []
    for client, servers in clients.items():
        events = sorted((s for matched in servers.values() for s in matched), key=lambda s: s.epoch_time)
        target = next(iter(servers)) if len(servers) == 1 else None
        findings.append(
            ThreatFinding(
                rule_id="SEC-REMOTE-EXEC-001",
                title="Uzaktan Komut Çalıştırma Şüphesi",
                severity=ThreatSeverity.MEDIUM,
                description=(
                    f"{client} adresi SMB üzerinden {target or f'{len(servers)} makine'} üzerinde servis ya da "
                    "zamanlanmış görev yoluyla komut çalıştırmış görünüyor (PsExec ve benzeri araçların izi). "
                    "Yönetici ya da yazılım dağıtım sunucusu da aynı izi bırakır; bu makinenin böyle bir görevi "
                    "yoksa çalınmış bir yönetici hesabı kullanılıyor olabilir."
                ),
                evidence={
                    "distinct_host_count": len(servers),
                    "remote_control_pipes": sorted({
                        s.name.rsplit("/", 1)[-1].lower() for s in events if s.kind == "control"
                    }),
                    "remote_exec_files": sorted({s.name for s in events if s.kind != "control"})[:_SAMPLE_SIZE],
                    "time_window_seconds": config.REMOTE_EXEC_TIME_WINDOW_SECONDS,
                    "first_seen_epoch": events[0].epoch_time,
                    "last_seen_epoch": events[-1].epoch_time,
                    "sampled_hosts": sorted(servers)[:_SAMPLE_SIZE],
                },
                source=client,
                destination=target,
                timestamp=events[0].epoch_time,
            )
        )

    logger.info("Uzaktan komut çalıştırma kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
