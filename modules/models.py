# modules/models.py
"""
Automated PCAP Forensic Analysis Tool - Data Models
Proje genelinde kullanılan veri yapılarını (Dataclass) barındırır.
"""
from dataclasses import asdict, dataclass, field, fields, make_dataclass
from enum import Enum
from typing import Any

from modules.app_layer.reader import AppMessage


@dataclass(frozen=True, slots=True)
class PacketInfo:
    """
    Ayrıştırılan her bir paketi temsil eden immutable veri sınıfı.

    `slots=True` bellek tüketimini azaltır.
    `frozen=True` ise paket oluşturulduktan sonra alanlarının
    değiştirilememesini garanti eder (adli veri bütünlüğü/chain of custody
    açısından önemlidir).
    """
    id: int
    epoch_time: float
    src_ip: str | None
    dst_ip: str | None
    is_ipv6: bool
    network_protocol: str                  # IPv4 / IPv6 / ARP / OTHER
    transport_protocol: str | None       # TCP / UDP / ICMP / ICMPv6 / GRE ... / None
    application_protocol: str | None     # DNS / HTTP / TLS / DHCP / SSH / FTP / NTP / SNMP / None
    length: int
    src_port: int | None
    dst_port: int | None
    tcp_flags: str | None

    # Bu paket bir DNS YANITI ise, yanıttaki A/AAAA cevap kayıtlarından
    # türetilen (ip, sorgulanan_hostname) ikilileri. DNS yanıtı değilse
    # veya çözümlenebilir bir A/AAAA kaydı yoksa boş tuple. Immutable
    # tuple kullanılır (liste değil) çünkü PacketInfo frozen'dır ve
    # varsayılan değer tüm örnekler arasında güvenle paylaşılabilmelidir.
    dns_answers: tuple[tuple[str, str], ...] = ()

    # Hem DNS query hem DNS response paketlerinde sorgulanan domain adı
    # ve kayıt tipini tutan alanlar.
    dns_query_name: str | None = None
    dns_query_type: str | None = None

    # DNS paketi bir YANIT mı (qr == 1)? Yanıtın kaynağı istemci değil DNS
    # sunucusudur; bu ayrım yapılmazsa sunucu, istemcinin davranışından
    # sorumlu tutulur (bkz. rules/dns_names.dns_client).
    dns_is_response: bool = False

    # ICMP/ICMPv6 mesaj tipi (8/128 = echo request, 0/129 = echo reply).
    icmp_type: int | None = None

    # DNS mesajının yanıt kodu (3 = ad bulunamadı) ve işlem numarası. Numara, bir
    # yanıtı sorgusuyla eşler; aynı sorguya gelen ikinci, farklı yanıt sahte olabilir.
    dns_rcode: int | None = None
    dns_transaction_id: int | None = None

    # HTTP, TLS, ARP, DHCP, LLMNR... bilgisi (modules/app_layer). Paketlerin
    # çoğunda None'dır; tek alan olması her pakete onlarca boş alan eklemez.
    app: AppMessage | None = None

    def to_dict(self) -> dict:
        """Nesneyi dictionary yapısına dönüştürür (Raporlama ve Jinja2 için)."""
        return asdict(self)


# Dondurulmuş sınıfın kurucusu her alanı `object.__setattr__` ile yazar; milyonlarca
# pakette ayrıştırma süresinin altıda biri buydu. Taslağın alanları PacketInfo'dan
# türetilir, böylece ikisi ayrışamaz.
_PacketDraft = make_dataclass(
    "_PacketDraft", [(f.name, f.type, field(default=f.default)) for f in fields(PacketInfo)], slots=True
)


def build_packet(*values: Any) -> PacketInfo:
    """`PacketInfo(*values)` ile aynı, dondurulmuş nesneyi yaklaşık üçte bir sürede kurar."""
    packet = _PacketDraft(*values)
    packet.__class__ = PacketInfo
    return packet


class ThreatSeverity(str, Enum):
    """
    Tehdit seviyelerini belirten Enum sınıfı.
    str kalıtımı sayesinde JSON/HTML serileştirmede kolaylık sağlar.
    """
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass(frozen=True, slots=True)
class ThreatFinding:
    """
    Tehdit tespit motoru tarafından üretilen tekil bulguyu temsil eder.

    frozen=True: Bir bulgu üretildikten sonra değiştirilemez
    (chain of custody / veri bütünlüğü).

    Attributes:
        rule_id: Kuralın benzersiz kimliği (Örn: SEC-RULE-001).
        title: Tehdidin kısa başlığı.
        severity: Tehdit önem derecesi (ThreatSeverity Enum).
        description: Detaylı açıklama ve adli analiz notu.
        evidence: Kurala özel kanıt verileri (Örn: taranan port sayısı, domain listesi).
        source: Tehdit kaynağı olan IP/Host.
        destination: Hedef IP/Host (Opsiyonel).
        timestamp: Tespiti tetikleyen ilk veya son olayın epoch zamanı.
    """
    rule_id: str
    title: str
    severity: ThreatSeverity
    description: str
    evidence: dict[str, Any]
    source: str
    destination: str | None = None
    timestamp: float | None = None

    def to_dict(self) -> dict:
        """Nesneyi dictionary yapısına dönüştürür (Raporlama ve Jinja2 için)."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class RuleFailure:
    """Çalışırken istisna atan, bu yüzden sonucu raporda BULUNMAYAN bir kural.

    Yalnızca istisnanın türü taşınır: mesajı capture'dan gelen metin içerebilir,
    ayrıntısı log'dadır.
    """
    rule: str
    error_type: str


class IntelSkipReason(str, Enum):
    """Genel bir IP'nin dış sağlayıcılara neden sorulmadığı."""

    DISABLED = "disabled"
    NO_API_KEY = "no_api_key"
    IP_LIMIT = "ip_limit"
    TIME_BUDGET = "time_budget"
    QUOTA = "quota"


@dataclass(frozen=True, slots=True)
class IntelCoverage:
    """Genel IP'lerin kaçının sorgulandığı.

    Sorgulanmayan IP hakkında hüküm yoktur; sayısı yazılmazsa okuyan kişi
    listede olmayan bir IP'yi "soruldu, temiz çıktı" sanabilir.
    """

    public_ip_count: int
    queried_ip_count: int
    skipped: tuple[tuple[IntelSkipReason, int], ...] = ()
    rate_limited_providers: tuple[str, ...] = ()

    @property
    def skipped_ip_count(self) -> int:
        return self.public_ip_count - self.queried_ip_count


@dataclass(frozen=True, slots=True)
class AnalysisDetails:
    """Sonuçların nasıl ve ne kadar eksiksiz üretildiği; her çıktıya yazılır."""

    failed_rules: tuple[RuleFailure, ...] = ()
    intel: IntelCoverage | None = None
    # Analizde kullanılan eşikler (config.current_settings).
    settings: dict[str, Any] = field(default_factory=dict)
    # Kullanıcının değiştirdiği eşikler (ad -> varsayılan değer).
    changed_settings: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ConnectionSummary:
    """En çok veri taşıyan bağlantılar tablosunun bir satırı (bkz. rules/flows.py `Flow`)."""

    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    sent_bytes: int
    received_bytes: int
    packets: int
    first_seen: float
    duration: float
    # False ise kayıt bağlantının ortasında başlamıştır ya da bağlantı UDP'dir:
    # `src`, bağlantıyı açan değil ilk paketi görülen uçtur.
    saw_start: bool

    @property
    def total_bytes(self) -> int:
        return self.sent_bytes + self.received_bytes


@dataclass(frozen=True, slots=True)
class TlsSite:
    """TLS ile bağlanılan bir ad ve bağlanan programın parmak izi. Yalnız bilgidir."""

    name: str | None
    ja4: str | None
    connections: int
    clients: int
    servers: int


@dataclass(slots=True)
class GeneralStatistics:
    """
    General Statistics modülünün ürettiği özet istatistikleri temsil eder.
    Threat Detector ve Reporter modülleri bu veriyi tüketir.

    NOT: Dağılım alanları (protocol_distribution vb.) bilinçli olarak
    `dict[str, int]` tipindedir, `Counter[str]` DEĞİL. statistics.py bu
    alanları hesaplarken Counter kullanabilir, ama dataclass'a atarken
    `dict(counter)` ile sade dict'e çevirmelidir. Aksi halde
    `dataclasses.asdict()` (to_dict / Jinja2 raporlama) Counter'ı
    yanlış yeniden inşa eder ve veriyi bozar.
    """
    total_packets: int
    total_bytes: int
    first_packet_time: float | None
    last_packet_time: float | None
    capture_duration: float

    protocol_distribution: dict[str, int]
    network_protocol_distribution: dict[str, int]
    transport_protocol_distribution: dict[str, int]
    application_protocol_distribution: dict[str, int]

    top_bandwidth_hosts: list[tuple[str, int]]
    top_source_ips: list[tuple[str, int]]
    top_destination_ips: list[tuple[str, int]]
    top_tcp_ports: list[tuple[int, int]]
    top_udp_ports: list[tuple[int, int]]

    timeline: dict[float, int]

    # IP -> hostname eşlemesi. DNS yanıt paketlerinden (soru adı + A/AAAA
    # cevap kaydı) türetilir. Bir IP için birden çok hostname görülürse en
    # sık geçen seçilir (bkz. statistics.py). Eşleşmesi olmayan IP'ler bu
    # sözlükte YER ALMAZ (raporlama katmanı .get(ip) ile sorgular).
    # Varsayılan None: bu alan olmadan yazılmış GeneralStatistics(...)
    # çağrıları (testlerde konumsal/anahtar sözcüklü) çalışmaya devam etsin.
    ip_hostname_map: dict[str, str] | None = None

    # Delil dosyasının EKSİK okunduğunu bildiren, analiste yönelik notlar (kesik
    # dosya, atlanan paket, okunamayan zaman damgası). Tüm çıktılara yazılır:
    # yalnızca log'da kalan bir uyarı, raporu okuyan kişiye ulaşmaz.
    capture_notes: list[str] = field(default_factory=list)

    # Ayna portunun ikinci kez yazdığı ve hiçbir sayıma katılmayan paketler. Not değildir:
    # delil eksik işlenmemiştir, ama dosyadaki paket sayısı rapordakinden bu kadar fazladır.
    duplicate_packets: int = 0

    # Gövdesinin yalnız başı okunan HTTP istekleri. Delil eksik değildir, ama saldırı izi
    # okunmayan kısımda olabilir; okuyan bunu bilmelidir.
    partly_read_requests: int = 0

    # En çok bayt taşıyan bağlantılar (tespit adımının akışlarından) ve TLS ile gidilen adlar.
    top_connections: list[ConnectionSummary] = field(default_factory=list)
    tls_sites: list[TlsSite] = field(default_factory=list)
    # Tabloya sığmayanlar dahil farklı (ad, parmak izi) sayısı.
    tls_site_count: int = 0

    def __post_init__(self) -> None:
        if self.ip_hostname_map is None:
            self.ip_hostname_map = {}

    def to_dict(self) -> dict:
        """Nesneyi dictionary yapısına dönüştürür (Raporlama ve Jinja2 için)."""
        return asdict(self)
