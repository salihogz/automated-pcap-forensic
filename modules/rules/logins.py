# modules/rules/logins.py
"""
Oturum denemesi kuralları: SEC-LOGIN-BURST-001 ve SEC-LOGIN-SPRAY-001.

Servislerin çoğunda bağlantı sayılır. SMB ve IMAP'te sıradan istemciler de sık bağlanır;
orada (ve SMTP'de) yalnız sunucunun REDDETTİĞİ parola sayılır.
"""
import logging
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from statistics import median
from typing import Final

import config
from modules.app_layer.ftp import LoginCommand
from modules.app_layer.login_steps import LoginStep
from modules.app_layer.mail_login import ImapLogin, ImapRefusal
from modules.app_layer.smb import SmbMessage
from modules.models import PacketInfo, ThreatFinding, ThreatSeverity
from modules.rules.context import DetectionContext
from modules.rules.flows import Flow
from modules.rules.windows import slide_count_windows, slide_distinct_windows

logger = logging.getLogger(__name__)

_SERVICE_NAMES: Final[dict[int, str]] = {
    25: "SMTP", 587: "SMTP", 2525: "SMTP",
    21: "FTP", 2121: "FTP", 22: "SSH", 23: "Telnet", 110: "POP3", 139: "SMB", 143: "IMAP", 445: "SMB", 1433: "MSSQL",
    2222: "SSH", 3306: "MySQL", 3389: "RDP", 5900: "VNC", 22222: "SSH",
}
_SMB_PORTS: Final = frozenset({139, 445})
# 22 en çok bu iki porta taşınır.
_SSH_PORTS: Final = frozenset({22, 2222, 22222})


def _collect_login_flows(ctx: DetectionContext) -> dict[tuple[str, str, int], list[Flow]]:
    """(kaynak, hedef, port) -> oturum açma servisine kurulan bağlantılar."""
    services: dict[tuple[str, str, int], list[Flow]] = defaultdict(list)
    for flow in ctx.flows:
        if flow.established and flow.dst_port in config.LOGIN_BURST_PORTS:
            services[flow.src_ip, flow.dst_ip, flow.dst_port].append(flow)
    return services


def _is_brief(flow: Flow, max_sent_bytes: int) -> bool:
    """Bitmiş, kısa ve küçük bir bağlantı mı?

    Kayıt sonunda hâlâ açık olan oturumun süresi bilinmez; yeni başlamış uzun bir
    oturum kısa sanılmasın diye bağlantının kapandığı görülmüş olmalıdır.
    """
    return (
        flow.closed and flow.duration <= config.LOGIN_ATTEMPT_MAX_DURATION_SECONDS and flow.sent_bytes <= max_sent_bytes
    )


def _find_bursts(dst_port: int, flows: list[Flow]) -> Iterator[tuple[int, list[Flow]]]:
    """Tek kaynağın tek servise yoğun bağlandığı pencereleri (pencere süresi, akışlar) olarak verir.

    SSH araçları bağlantı başına birkaç parola dener ve kısa bir liste genel
    eşiğe ulaşmadan biter. SSH'ta daha düşük eşik ancak boyutla güvenlidir:
    başarılı bir oturum daha çok, yalnız portu yoklayan bir izleme aracı daha az
    bayt gönderir.
    """
    window = config.LOGIN_BURST_TIME_WINDOW_SECONDS
    found = False
    for left, right in slide_count_windows(flows, window, config.LOGIN_BURST_CONNECTION_THRESHOLD):
        found = True
        yield window, flows[left:right]

    # Genel eşik aşıldıysa kaynak zaten bildirildi; kalan birkaç bağlantı yeni bir olay değildir.
    if found or dst_port not in _SSH_PORTS:
        return
    window = config.SSH_BURST_TIME_WINDOW_SECONDS
    attempts = [
        flow for flow in flows
        if flow.sent_bytes >= config.SSH_ATTEMPT_MIN_SENT_BYTES and _is_brief(flow, config.SSH_ATTEMPT_MAX_SENT_BYTES)
    ]
    for left, right in slide_count_windows(attempts, window, config.SSH_BURST_CONNECTION_THRESHOLD):
        yield window, attempts[left:right]


@dataclass(frozen=True, slots=True)
class _Attempt:
    """Tek bir parola denemesi."""

    epoch_time: float
    src_ip: str
    src_port: int


type _Service = tuple[str, str, int]  # kaynak, hedef, port


def _collect_refusals(packets: list[PacketInfo]) -> dict[_Service, list[_Attempt]]:
    """SMB, IMAP ve SMTP sunucularının reddettiği parolalar, zamana göre sıralı."""
    refusals: dict[_Service, list[_Attempt]] = defaultdict(list)
    logins: dict[tuple, set[bytes]] = defaultdict(set)
    for packet in packets:
        app = packet.app
        if isinstance(app, ImapLogin):
            logins[packet.src_ip, packet.src_port, packet.dst_ip].update(app.tags)
            continue
        if packet.epoch_time <= 0:
            continue
        if isinstance(app, SmbMessage):
            # İstemci de "reddedildi" biçiminde mesaj yollayabilir; böyle 25 paket kuralı düşürüp SSH kaba
            # kuvvetini saklıyordu. Reddi yalnız sunucu verir.
            if packet.src_port not in _SMB_PORTS:
                continue
            count = sum(command.refuses_login for command in app.commands)
        elif isinstance(app, ImapRefusal):
            asked = logins.get((packet.dst_ip, packet.dst_port, packet.src_ip), ())
            count = sum(is_login or tag in asked for tag, is_login in app.answers)
        elif app is LoginStep.REFUSED:
            count = 1
        else:
            continue
        attempt = _Attempt(packet.epoch_time, packet.dst_ip, packet.dst_port)
        refusals[packet.dst_ip, packet.src_ip, packet.src_port] += [attempt] * count
    for attempts in refusals.values():
        attempts.sort(key=lambda attempt: attempt.epoch_time)
    return refusals


def _find_repeated_passwords(ctx: DetectionContext, reported: set[_Service]) -> list[ThreatFinding]:
    """Bağlantı sayısından bağımsız, parola başına sayılan denemeler.

    FTP/POP3: sunucu bağlantıyı kapatmıyorsa saldırgan yüzlerce parolayı tek bağlantıda
    dener ve bağlantı sayan ölçü tek bir oturum görür. SMB/IMAP/SMTP: bkz. dosya başı.
    """
    groups: dict[_Service, list[_Attempt]] = defaultdict(list)
    for packet in ctx.app_packets:
        if isinstance(packet.app, LoginCommand) and packet.app.sends_password and packet.epoch_time > 0:
            groups[packet.src_ip, packet.dst_ip, packet.dst_port].append(
                _Attempt(packet.epoch_time, packet.src_ip, packet.src_port)
            )
    refusals = _collect_refusals(ctx.app_packets)
    findings = []
    window = config.LOGIN_BURST_TIME_WINDOW_SECONDS
    for service, tries in (groups | refusals).items():
        if service in reported:
            continue
        src_ip, dst_ip, dst_port = service
        action = "reddedilen {} parola denemesi yaptı" if service in refusals else "{} kez parola gönderdi"
        name = _SERVICE_NAMES.get(dst_port, "oturum")
        tries.sort(key=lambda attempt: attempt.epoch_time)
        for left, right in slide_count_windows(tries, window, config.LOGIN_BURST_CONNECTION_THRESHOLD):
            attempts = tries[left:right]
            findings.append(ThreatFinding(
                rule_id="SEC-LOGIN-BURST-001",
                title="Yoğun Oturum Açma Denemesi Tespiti",
                severity=ThreatSeverity.MEDIUM,
                description=(
                    f"{src_ip}, {dst_ip} adresindeki {name} servisine (port {dst_port}) {window} "
                    f"saniye içinde {action.format(len(attempts))}."
                ),
                evidence={
                    "attempt_count": len(attempts),
                    "connection_count": len({attempt.src_port for attempt in attempts}),
                    "target_port": dst_port,
                    "time_window_seconds": window,
                    "first_seen_epoch": attempts[0].epoch_time,
                    "last_seen_epoch": attempts[-1].epoch_time,
                },
                source=src_ip,
                destination=dst_ip,
                timestamp=attempts[0].epoch_time,
            ))
    return findings


def detect_login_bursts(ctx: DetectionContext) -> list[ThreatFinding]:
    """Bir oturum açma servisine kısa sürede kurulan çok sayıda bağlantıyı tespit eder.

    SEC-FAILED-TCP-001'den FARKI: o kural YANITSIZ bağlantıları sayar. Parola
    denemesinde ise servis her bağlantıyı kabul eder, reddedilen paroladır;
    bağlantıların hepsi TCP açısından başarılı görünür.

    Parolanın denendiği ya da tuttuğu paket başlıklarından bilinemez (RDP ve SSH
    şifrelidir). Bu yüzden önem MEDIUM'dur ve metin kesin konuşmaz: sık bağlanan
    bir yönetim betiği de aynı izi bırakır.
    """
    logger.info("Yoğun oturum denemesi kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []

    for (src_ip, dst_ip, dst_port), flows in _collect_login_flows(ctx).items():
        for time_window, window in _find_bursts(dst_port, flows):
            service = _SERVICE_NAMES.get(dst_port, "oturum")
            findings.append(
                ThreatFinding(
                    rule_id="SEC-LOGIN-BURST-001",
                    title="Yoğun Oturum Açma Denemesi Tespiti",
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"{src_ip}, {dst_ip} adresindeki {service} servisine (port {dst_port}) {time_window} "
                        f"saniye içinde {len(window)} bağlantı kurdu. Parola denemesi olabilir; denemelerin "
                        "sonucu ağ kaydından anlaşılamaz."
                    ),
                    evidence={
                        "connection_count": len(window),
                        "target_port": dst_port,
                        "time_window_seconds": time_window,
                        "median_duration_seconds": round(median(flow.duration for flow in window), 1),
                        "median_sent_bytes": round(median(flow.sent_bytes for flow in window)),
                        "median_received_bytes": round(median(flow.received_bytes for flow in window)),
                        "first_seen_epoch": window[0].first_seen,
                        "last_seen_epoch": window[-1].first_seen,
                    },
                    source=src_ip,
                    destination=dst_ip,
                    timestamp=window[0].first_seen,
                )
            )

    findings += _find_repeated_passwords(ctx, {(f.source, f.destination, f.evidence["target_port"]) for f in findings})
    logger.info("Yoğun oturum denemesi kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings


def _find_distributed_refusals(ctx: DetectionContext) -> list[ThreatFinding]:
    """Çok sayıda kaynağın aynı SMB, IMAP ya da SMTP sunucusunda reddedilen parolaları."""
    window = config.LOGIN_BURST_TIME_WINDOW_SECONDS
    servers: dict[tuple[str, int], list[_Attempt]] = defaultdict(list)
    for (_, dst_ip, dst_port), attempts in _collect_refusals(ctx.app_packets).items():
        # Tek başına yoğun deneyen kaynak SEC-LOGIN-BURST-001'de zaten yazıyor.
        if not any(slide_count_windows(attempts, window, config.LOGIN_BURST_CONNECTION_THRESHOLD)):
            servers[dst_ip, dst_port] += attempts
    findings = []
    for (dst_ip, dst_port), attempts in servers.items():
        name = _SERVICE_NAMES.get(dst_port, "oturum")
        attempts.sort(key=lambda attempt: attempt.epoch_time)
        for left, right, sources in slide_distinct_windows(
            attempts, window, config.LOGIN_SPRAY_SOURCE_THRESHOLD, lambda attempt: attempt.src_ip
        ):
            found = attempts[left:right]
            findings.append(ThreatFinding(
                rule_id="SEC-LOGIN-SPRAY-001",
                title="Dağıtık Oturum Açma Denemesi Tespiti",
                severity=ThreatSeverity.MEDIUM,
                description=(
                    f"{dst_ip} adresindeki {name} servisi (port {dst_port}) {window} saniye içinde "
                    f"{len(sources)} farklı kaynaktan gelen {len(found)} parola denemesini reddetti. Birçok adrese "
                    "bölünmüş bir parola denemesi olabilir."
                ),
                evidence={
                    "distinct_source_count": len(sources),
                    "attempt_count": len(found),
                    "target_port": dst_port,
                    "time_window_seconds": window,
                    "first_seen_epoch": found[0].epoch_time,
                    "last_seen_epoch": found[-1].epoch_time,
                    "sampled_sources": sorted(sources)[:10],
                },
                source="VARIOUS",
                destination=dst_ip,
                timestamp=found[0].epoch_time,
            ))
    return findings


def detect_distributed_logins(ctx: DetectionContext) -> list[ThreatFinding]:
    """Tek servise çok sayıda farklı kaynaktan gelen kısa oturum denemelerini tespit eder.

    SEC-LOGIN-BURST-001'den FARKI: o kural kaynak başına sayar; parola listesini
    onlarca adrese bölen saldırgan her birinde eşiğin altında kalır.

    Kalabalık bir sunucuyu ayıran, oturumların uzun ya da veri taşıyor olmasıdır.
    Çok istemcili bir veritabanı ya da FTP sunucusu yine de aynı izi bırakabilir;
    bu yüzden önem MEDIUM'dur ve metin kesin konuşmaz.
    """
    logger.info("Dağıtık oturum denemesi kuralı çalıştırılıyor...")
    findings: list[ThreatFinding] = []
    time_window = config.LOGIN_BURST_TIME_WINDOW_SECONDS

    services: dict[tuple[str, int], list[Flow]] = defaultdict(list)
    for (_, dst_ip, dst_port), flows in _collect_login_flows(ctx).items():
        # Tek başına yoğun deneyen kaynak SEC-LOGIN-BURST-001'de zaten yazıyor.
        if any(_find_bursts(dst_port, flows)):
            continue
        limit = config.LOGIN_SPRAY_SSH_MAX_SENT_BYTES if dst_port in _SSH_PORTS else config.LOGIN_SPRAY_MAX_SENT_BYTES
        services[dst_ip, dst_port].extend(flow for flow in flows if _is_brief(flow, limit))

    for (dst_ip, dst_port), attempts in services.items():
        attempts.sort(key=lambda flow: flow.first_seen)
        for left, right, sources in slide_distinct_windows(
            attempts, time_window, config.LOGIN_SPRAY_SOURCE_THRESHOLD, lambda flow: flow.src_ip
        ):
            window = attempts[left:right]
            service = _SERVICE_NAMES.get(dst_port, "oturum")
            findings.append(
                ThreatFinding(
                    rule_id="SEC-LOGIN-SPRAY-001",
                    title="Dağıtık Oturum Açma Denemesi Tespiti",
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"{dst_ip} adresindeki {service} servisine (port {dst_port}) {time_window} saniye içinde "
                        f"{len(sources)} farklı kaynaktan {len(window)} kısa bağlantı kuruldu. Birçok adrese bölünmüş "
                        "bir parola denemesi olabilir; çok istemcili bir sunucuda kısa oturumlar da aynı izi bırakır."
                    ),
                    evidence={
                        "distinct_source_count": len(sources),
                        "connection_count": len(window),
                        "target_port": dst_port,
                        "time_window_seconds": time_window,
                        "median_duration_seconds": round(median(flow.duration for flow in window), 1),
                        "median_sent_bytes": round(median(flow.sent_bytes for flow in window)),
                        "median_received_bytes": round(median(flow.received_bytes for flow in window)),
                        "first_seen_epoch": window[0].first_seen,
                        "last_seen_epoch": window[-1].first_seen,
                        "sampled_sources": sorted(str(ip) for ip in sources)[:10],
                    },
                    source="VARIOUS",
                    destination=dst_ip,
                    timestamp=window[0].first_seen,
                )
            )

    findings += _find_distributed_refusals(ctx)
    logger.info("Dağıtık oturum denemesi kuralı tamamlandı. %d bulgu üretildi.", len(findings))
    return findings
