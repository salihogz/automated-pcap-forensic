"""
Proje yapılandırma ayarları ve sabit değerler.

Bu modülü içe aktarmanın yan etkisi yoktur. Daha önce import sırasında klasör
açıyordu; modülü yalnızca okumak isteyen bir araç ya da salt okunur bir kurulum
bu yüzden hata alıyordu. Klasörü, içine yazan kod açar.
"""
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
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

# --------------------------------------------------------------------
# Threat Detection: Port Scan
# --------------------------------------------------------------------
# Aynı kaynak IP'nin (src_ip), aynı hedef IP'ye (dst_ip),
# belirtilen zaman penceresi içerisinde erişmeye çalıştığı benzersiz
# hedef port sayısı bu eşiği aşarsa Port Scan olarak değerlendirilir.
PORT_SCAN_TIME_WINDOW_SECONDS: int = 60
PORT_SCAN_PORT_THRESHOLD: int = 15

# Ephemeral (geçici/istemci) port aralığının başlangıcı. Linux varsayılanı
# 32768-60999, IANA önerisi 49152-65535'tir; ikisini de kapsayacak şekilde
# daha geniş (daha temkinli) olan alt sınır seçilmiştir.
#
# Neden gerekli olduğu ve elediği yanlış-pozitif:
# rules/port_scans._is_probable_response_packet docstring'i.
EPHEMERAL_PORT_MIN: int = 32768

# --------------------------------------------------------------------
# Threat Detection: Diğer Kurallar
# --------------------------------------------------------------------
SYN_SCAN_TIME_WINDOW_SECONDS: int = 60
SYN_SCAN_PORT_THRESHOLD: int = 10

# Yatay tarama: tek kaynağın aynı porttan yanıt alamadığı farklı host sayısı.
HOST_SWEEP_TIME_WINDOW_SECONDS: int = 60
HOST_SWEEP_HOST_THRESHOLD: int = 20

ICMP_FLOOD_TIME_WINDOW_SECONDS: int = 10
# Gerçek flood (CTU-13 Rbot) 10 saniyede 933 paket gönderdi. Yol izleme aracı `mtr`
# durak başına saniyede bir ping atar: ölçülen değer 153, 30 durakta en çok 300.
ICMP_FLOOD_PACKET_THRESHOLD: int = 400

FAILED_TCP_TIME_WINDOW_SECONDS: int = 60
FAILED_TCP_ATTEMPT_THRESHOLD: int = 20

# Bir SYN'in "yanıtlanmış" sayılması için SYN-ACK'in gelmesi gereken süre.
#
# NEDEN SÜRE SINIRI GEREKLİ: Yanıtlar süresiz aranırsa, aynı 4'lü (kaynak IP,
# kaynak port, hedef IP, hedef port) sonradan yeniden kullanıldığında -- çekirdek
# ephemeral portları geri dönüşüme sokar -- ikinci bağlantının SYN-ACK'i,
# saatler önceki YANITSIZ bir SYN'i geçmişe dönük "yanıtlanmış" gösterir ve
# kanıt sessizce kaybolur. Tersi de olur: capture'ın başındaki başarılı bir
# bağlantı, aynı 4'lü üzerinde çok sonra gerçekleşen gerçek bir başarısızlığı
# gizler.
#
# 10 saniye, gerçek bir TCP el sıkışması için fazlasıyla cömerttir (RTT
# milisaniye mertebesindedir; uydu bağlantılarında bile bir saniyenin
# altındadır), ama port yeniden kullanımının pratikte gerçekleşebileceği
# süreden kısadır.
FAILED_TCP_HANDSHAKE_TIMEOUT_SECONDS: int = 10

# --------------------------------------------------------------------
# Threat Detection: SYN Flood (hacimsel)
# --------------------------------------------------------------------
# Tek bir hedef servise (IP + port) kısa sürede yönelen SYN yoğunluğu.
#
# SEC-SYN-SCAN-001'den FARKI: tarama kuralı tek kaynaktan ÇOK SAYIDA FARKLI
# PORTA bakar; flood ise TEK BİR PORTA çok sayıda SYN gönderir, üstelik
# kaynak IP'ler sahte (spoofed) olabileceği için kaynağa göre değil HEDEFE
# göre gruplanmalıdır. Bu yüzden iki kural birbirini kapsamaz.
#
# Eşik bilinçli olarak yüksek: meşru trafikte (yük testi, bir haber sitesinin
# açılışında onlarca paralel bağlantı) saniyede onlarca SYN olağandır;
# saniyede 50+ SYN aynı servise, kaba kuvvet ya da hacimsel saldırı işaretidir.
SYN_FLOOD_TIME_WINDOW_SECONDS: int = 10
SYN_FLOOD_PACKET_THRESHOLD: int = 500

# --------------------------------------------------------------------
# Threat Detection: UDP Flood (hacimsel)
# --------------------------------------------------------------------
# Tek bir hedefe yönelen, YANITSIZ kalan UDP yoğunluğu. Hacim tek başına ayırt
# etmez: ölçülen 38 kayıtta sıradan bir DNS akışı 10 saniyede 6014 pakete
# çıkıyor ama neredeyse her paketi yanıtlanıyor. Gerçek flood (CTU-13 senaryo 4)
# 2504 paket ve sıfır yanıt; yanıtsız zararsız trafiğin en yükseği 473 paketti.
UDP_FLOOD_TIME_WINDOW_SECONDS: int = 10
UDP_FLOOD_PACKET_THRESHOLD: int = 1000
# QUIC indirmesinde onaylar seyrektir (kabaca 10 pakette 1); oran bunun
# belirgin biçimde altında tutulur ki hızlı bir indirme flood sayılmasın.
UDP_FLOOD_MAX_REPLY_RATIO: float = 0.02
# Syslog, SNMP trap, NetFlow/sFlow/IPFIX: tasarım gereği yanıtsız toplama portları.
UDP_ONE_WAY_PORTS: tuple[int, ...] = (162, 514, 2055, 4739, 6343, 9995, 9996)
# Tek akıştan (RTP, kamera) ya da yalnız bu portlara gelen trafik bu sayıya kadar LOW kalır.
UDP_ONE_WAY_PACKET_LIMIT: int = 5000

# Sahte kaynaklı sel, her kaynak (ICMP) ya da her port (SYN) ayrı ayrı sayılınca eşiğe
# ulaşmaz. Hedef başına toplam sayım en az bu kadar farklı kaynak görürse yapılır; daha az
# kaynakla çok porta giden SYN zaten port taramasıdır.
SPOOFED_FLOOD_MIN_SOURCES: int = 50
# nmap yanıtsız bir portu en çok 10 kez yeniden dener; porta bundan çok SYN düşüyorsa tarama değildir.
SYN_SCAN_MAX_PROBES_PER_PORT: int = 10

# traceroute her sondada UDP hedef portunu bir artırır; bu aralık port taraması sayılmaz.
TRACEROUTE_UDP_FIRST_PORT: int = 33434
TRACEROUTE_UDP_LAST_PORT: int = 33534

# --------------------------------------------------------------------
# Akışlar (rules/flows.py)
# --------------------------------------------------------------------
# Bu süre sessiz kalan uç nokta çiftinde yeni bir akış başlayabilir. TCP'de
# ayrıca yeni bir SYN gerekir (gerekçe: flows._starts_new_flow).
FLOW_TCP_IDLE_SECONDS: int = 300
FLOW_UDP_IDLE_SECONDS: int = 60

# --------------------------------------------------------------------
# Threat Detection: Yoğun oturum denemesi
# --------------------------------------------------------------------
# CTU-13'te dışarıdan RDP'ye yüklenen sekiz kaynak 300 saniyede 27-69 bağlantı
# kurdu. IMAP ve SMB listede YOKTUR: sıradan istemciler bunlara art arda bağlanır. O iki
# serviste bağlantı değil, sunucunun reddettiği parola sayılır (rules/logins.py).
LOGIN_BURST_TIME_WINDOW_SECONDS: int = 300
LOGIN_BURST_CONNECTION_THRESHOLD: int = 20
# FTP, SSH, Telnet, POP3, MSSQL, SSH, MySQL, RDP, VNC, SSH
LOGIN_BURST_PORTS: tuple[int, ...] = (21, 22, 23, 110, 1433, 2222, 3306, 3389, 5900, 22222)

# --------------------------------------------------------------------
# Threat Detection: Düzenli aralıklı bağlantı (beaconing)
# --------------------------------------------------------------------
# Aralıkların en az bu kadarı ortanca aralığa toleransla uymalıdır. Ölçülen
# botnetlerde oran 0.73-0.91; sınırın altındaki 0.50-0.69 bandında hem zararlı
# hem temiz kayıtlar vardı, bu yüzden daha gevşetilmedi.
BEACON_MIN_CONNECTIONS: int = 10
BEACON_MIN_INTERVAL_SECONDS: int = 10
BEACON_INTERVAL_TOLERANCE: float = 0.10
BEACON_MIN_REGULAR_RATIO: float = 0.70
# Bu süre içinde açılan bağlantılar aynı bağlanma anının parçası sayılır.
BEACON_PARALLEL_SECONDS: int = 1
# Zamanlayıcıyla bağlandığı bilinen güncelleme, ölçüm ve bağlantı denetimi
# servisleri. Bulgu SİLİNMEZ, INFO'ya iner (risk skoruna girmez). Herkesin
# içerik koyabildiği adlar (bulut depolama, google-analytics.com, github.com)
# bilerek yoktur: zararlı yazılımlar onları yönetim kanalı olarak kullanır.
BEACON_KNOWN_SERVICES: tuple[str, ...] = (
    "windowsupdate.com", "update.microsoft.com", "events.data.microsoft.com",
    "msftconnecttest.com", "msftncsi.com", "go-mpulse.net", "telemetry.mozilla.org",
    "detectportal.firefox.com", "connectivitycheck.gstatic.com", "captive.apple.com",
    "connectivity-check.ubuntu.com",
)

# --------------------------------------------------------------------
# Threat Detection: Spam gönderimi
# --------------------------------------------------------------------
# CTU-13'te spam gönderen dört makine 300 saniyede en çok 93-163 farklı sunucu
# denedi; normal kayıtların hiçbirinde dışarıya giden 25. port denemesi yok.
# Eşik, yavaş gönderen bir bot için 3 kat pay bırakır.
SPAM_TIME_WINDOW_SECONDS: int = 300
SPAM_SERVER_THRESHOLD: int = 30

# --------------------------------------------------------------------
# Threat Detection: Gizli tarama (FIN, NULL, XMAS)
# --------------------------------------------------------------------
# nmap'in varsayılan taraması 100 saniyede 1000 port dener; ölçülen 51 kaydın
# hiçbirinde bu paketler yok. Eşik yine de birkaç bozuk paketin alarm
# vermeyeceği kadar yüksektir. Pencere uzun tutuldu: portlar
# arasında 15 saniye bekleyen bir tarama (nmap -T1) 300 saniyede 20 port dener.
STEALTH_SCAN_TIME_WINDOW_SECONDS: int = 300
STEALTH_SCAN_PORT_THRESHOLD: int = 10

# --------------------------------------------------------------------
# Threat Detection: Ping ile ağ keşfi
# --------------------------------------------------------------------
# nmap bir /24 ağda 49 saniyede 248 hosta ping attı. Ölçülen 51 kayıtta tek
# kaynak 60 saniyede en çok 6 farklı hosta ping attı (o da bir botnet kaydı);
# normal kayıtlarda hiç ping yok.
PING_SWEEP_TIME_WINDOW_SECONDS: int = 60
PING_SWEEP_HOST_THRESHOLD: int = 20

# --------------------------------------------------------------------
# Threat Detection: Eşler arası (P2P) trafik
# --------------------------------------------------------------------
# CTU-13 senaryo 12'deki (NSIS) üç bulaşmış makine 60 saniyede en çok 224-335
# farklı dış adres aradı: 157-276 farklı port, adreslerin %35-56'sı yanıtsız.
# Normal 13 kayıtta en yüksek değer 1, bütün diğer kayıtlarda 14 adresti.
P2P_TIME_WINDOW_SECONDS: int = 60
P2P_HOST_THRESHOLD: int = 100
# Hep aynı portu kullanan botnet'ler bu yüzden kaçar; onları UDP taramasından
# ve oyun sunucusu listesinden ayıran bir iz başlıklarda yoktur.
P2P_PORT_THRESHOLD: int = 20
P2P_MIN_UNANSWERED_RATIO: float = 0.10
# DNS, NTP, QUIC: sıradan istemci de bunlarla çok sayıda adres arar.
P2P_IGNORED_PORTS: tuple[int, ...] = (53, 123, 443)

# --------------------------------------------------------------------
# Threat Detection: ICMP tüneli
# --------------------------------------------------------------------
# Boyu istekle uyuşmayan ping yanıtı: tünel kaydında 60 saniyede 9-10 farklı boy
# ve 88 yanıt; ölçülen öbür kayıtların hiçbirinde istekli tek uyumsuz yanıt yoktu.
# 5 boy, kısaltılmış ve 60 bayta tamamlanmış yanıtlara (birer boy) pay bırakır.
ICMP_TUNNEL_TIME_WINDOW_SECONDS: int = 60
ICMP_TUNNEL_SIZE_THRESHOLD: int = 5
ICMP_TUNNEL_REPLY_THRESHOLD: int = 20
# Yanıt en geç bu süre önceki istekle eşleştirilir. Süresiz olsaydı uzun bir
# tünelde her boy er geç bir istekte de görülür ve tünel gizlenirdi.
ICMP_TUNNEL_REPLY_TIMEOUT_SECONDS: int = 5

# --------------------------------------------------------------------
# Threat Detection: Dışarıya açık servisler
# --------------------------------------------------------------------
# Sayı eşiği yoktur: dış adresten özel adresli makineye kurulup veriyle yanıtlanan
# TEK bağlantı alarmdır. İki laboratuvar saldırısında birer adres çifti çıktı, normal
# kayıtların hiçbirinde çıkmadı; ama o kayıtlarda dışarıdan özel adrese kurulan bağlantı
# neredeyse hiç yok, yani yanlış alarm oranı gerçek bir ağda ölçülmüş değildir.
# HTTP gibi dışarıya açılması olağan portlar ve bilerek açılan SSH burada yoktur.
EXPOSED_DATABASE_PORTS: tuple[int, ...] = (1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 11211, 27017)
# SMB, RDP, VNC ve WinRM.
EXPOSED_REMOTE_PORTS: tuple[int, ...] = (139, 445, 3389, 5900, 5901, 5985, 5986)

# --------------------------------------------------------------------
# Threat Detection: İç ağda yayılma
# --------------------------------------------------------------------
# Laboratuvar kaydında tek makine 40 iç hedefe SMB bağlantısı kurdu. Normal
# kayıtlarda en yüksek değer 1, CTU-13'te bulaşmış bir makinede 7'dir. Eşik, birkaç
# dosya, yazıcı ve etki alanı sunucusuna birden bağlanan istemciye pay bırakır.
LATERAL_TIME_WINDOW_SECONDS: int = 300
LATERAL_HOST_THRESHOLD: int = 10
# NetBIOS, SMB, RDP, WinRM
LATERAL_PORTS: tuple[int, ...] = (139, 445, 3389, 5985, 5986)

# --------------------------------------------------------------------
# Threat Detection: Kısa ve dağıtık oturum denemesi
# --------------------------------------------------------------------
# Ölçülen parola denemelerinde SSH bağlantısı en çok 19, Telnet 15 saniye sürdü;
# kalabalık bir SSH sunucusunun olağan oturumları 23-58 saniyeydi.
LOGIN_ATTEMPT_MAX_DURATION_SECONDS: int = 20
# Kısa SSH parola listesi: iki kayıtta bir saniyede 7 ve 14 bağlantı, her biri
# 1947-2729 bayt gönderdi (uzun listede en çok 2911). `ssh host true` gibi en kısa
# başarılı oturum yaklaşık 3400 bayttır; portu yoklayan izleme aracı birkaç yüz.
# Kuantum sonrası anahtar değişimi yapan bir deneme aracı üst sınırı aşar ve kaçar;
# sınır yükseltilseydi sık bağlanan bir yönetim betiği alarm verirdi.
SSH_BURST_TIME_WINDOW_SECONDS: int = 60
SSH_BURST_CONNECTION_THRESHOLD: int = 5
SSH_ATTEMPT_MIN_SENT_BYTES: int = 1500
SSH_ATTEMPT_MAX_SENT_BYTES: int = 3200
# Dağıtık deneme: laboratuvar kaydında 40 kaynak üçer kez denedi. Öbür kayıtlarda
# kısa bağlantı kuran en çok 1 kaynak, olağan kalabalık sunucuda 12 istemci vardı.
LOGIN_SPRAY_SOURCE_THRESHOLD: int = 15
# RDP denemeleri 5963 bayta kadar gönderdi. SSH'ta sınır daha düşüktür: güncel bir
# istemcinin başarılı kısa oturumu (ör. git) yaklaşık 4900 bayttan başlar.
LOGIN_SPRAY_MAX_SENT_BYTES: int = 6000
LOGIN_SPRAY_SSH_MAX_SENT_BYTES: int = 4500

# --------------------------------------------------------------------
# Threat Detection: Uzun süreye yayılmış veri sızdırma
# --------------------------------------------------------------------
# Hacim SEC-EXFIL-001 ile aynıdır, süre 5 dakika yerine 6 saattir. Laboratuvar
# kaydı 120 MB gönderdi, oran 825'ti; normal kayıtlarda tek dış adrese bu oranla
# giden en yüksek hacim 0.8 MB. Hiç veri dönmese de TCP onayları gidenin %2-4'ü
# kadar yer tutar, bu yüzden oran 10'dan çok yükseltilemez.
SLOW_EXFIL_TIME_WINDOW_SECONDS: int = 21600
SLOW_EXFIL_THRESHOLD_BYTES: int = 50 * 1024 * 1024
SLOW_EXFIL_MIN_SENT_RATIO: int = 10

# --------------------------------------------------------------------
# Threat Detection: Yansıtma (amplification) saldırısı
# --------------------------------------------------------------------
# İstenmemiş yanıt gönderen farklı sunucu sayısı: iki gerçek saldırıda 69 (DNS) ve
# 4028 (SNMP), ikisi de 1 MB üstü; 51 kayıtta tekil bir hedefe en çok 3 sunucu, 4 KB.
AMPLIFICATION_TIME_WINDOW_SECONDS: int = 10
AMPLIFICATION_SERVER_THRESHOLD: int = 10
AMPLIFICATION_MIN_BYTES: int = 50_000
# Servis portundan servis portuna giden küçük paket istek olabilir (NTP isteği 90 bayt).
AMPLIFICATION_SAME_PORT_MIN_BYTES: int = 200
# QOTD, CHARGEN, DNS, Portmap, NTP, NetBIOS, SNMP, CLDAP, MSSQL, SSDP, ARMS,
# WS-Discovery, mDNS, Memcached
AMPLIFICATION_PORTS: tuple[int, ...] = (
    17, 19, 53, 111, 123, 137, 161, 389, 1434, 1900, 3283, 3702, 5353, 11211,
)

# --------------------------------------------------------------------
# Threat Detection: TCP flood (ACK, RST, SYN-ACK)
# --------------------------------------------------------------------
# Bağlantısız paket: ACK flood'unda 10 saniyede 4980, gerçek SYN-ACK yansıtmasında
# 7678; 51 kayıtta en çok 3. Eşik SYN flood ile aynı tutuldu.
TCP_FLOOD_TIME_WINDOW_SECONDS: int = 10
TCP_FLOOD_PACKET_THRESHOLD: int = 500

# --------------------------------------------------------------------
# Threat Detection: Slowloris (yavaş HTTP)
# --------------------------------------------------------------------
# Aynı anda açık, veri taşımayan bağlantı: 51 kayıtta sıradan bir tarayıcı bir
# sunucuya en çok 10, bir bot 24 tuttu. Saldırı araçları 50 ile 250 arasında açar.
SLOWLORIS_CONNECTION_THRESHOLD: int = 50
# Sunucular yarım kalan isteği çoğunlukla 20-60 saniyede keser.
SLOWLORIS_MIN_DURATION_SECONDS: int = 15
# Yalnız veri sayılır, başlıklar düşülür. TLS el sıkışması sertifika yüzünden bunu
# aşar: HTTPS üzerinden saldırı kaçar, karşılığında boşta bekleyen istemciler elenir.
SLOWLORIS_MAX_REPLY_BYTES: int = 1000
# Yavaş saldırı 10-15 saniyede bir satır gönderir; dosya yükleyen istemci çok daha hızlıdır.
SLOWLORIS_MAX_SENT_BYTES_PER_SECOND: int = 50
SLOWLORIS_PORTS: tuple[int, ...] = (80, 443, 8000, 8080, 8443, 8888)

# Aşağıdaki kurallarda "TAHMİN, ölçülmedi" eşiğin üst sınırının aranmadığını söyler. Bu değerlerle
# ölçülen normal kayıtların hiçbiri LOW üstü bulgu üretmedi (README, Known limitations).

# --------------------------------------------------------------------
# Threat Detection: Var olmayan alan adları
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Farklı TEMEL alan adı sayılır; arama sonekiyle yinelenen
# sorgular tek ad sayıldığı için sıradan bir istemci bu sayıya zor ulaşır.
NXDOMAIN_TIME_WINDOW_SECONDS: int = 300
NXDOMAIN_DOMAIN_THRESHOLD: int = 30

# --------------------------------------------------------------------
# Threat Detection: DNS yeniden bağlama
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Saldırı, tarayıcının DNS önbelleği dolunca (dakikalar) tamamlanır.
DNS_REBIND_TIME_WINDOW_SECONDS: int = 300
# Bu kadar farklı alan adı aynı iç adrese dönüyorsa engelleme sayfası sayılır (LOW).
DNS_REBIND_SHARED_DOMAIN_COUNT: int = 3

# --------------------------------------------------------------------
# Threat Detection: Sahte DNS yanıtı
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Sorgudan sonra bu süre içinde gelen yanıtlar aynı işleme sayılır.
DNS_SPOOF_REPLY_SECONDS: int = 10
# Tek çelişki filtreleyen bir ağ cihazından da gelebilir; bu sayıda HIGH olur.
DNS_SPOOF_HIGH_CONFLICT_COUNT: int = 3
DNS_SPOOF_GUESS_WINDOW_SECONDS: int = 10
DNS_SPOOF_WRONG_ID_THRESHOLD: int = 20

# --------------------------------------------------------------------
# Threat Detection: LLMNR/NetBIOS ad zehirleme
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Bir makinenin kendi adları (bilgisayar, çalışma grubu, takma ad)
# süreyle artmaz; pencere bu yüzden uzun, sakin ağdaki seyrek sorular da toplanır.
NAME_POISON_TIME_WINDOW_SECONDS: int = 3600
NAME_POISON_NAME_THRESHOLD: int = 4
# mDNS'te bir sunucunun birkaç takma adı olabilir; eşik bu yüzden daha yüksektir.
NAME_POISON_MDNS_NAME_THRESHOLD: int = 15
# Tek ada (wpad) yanıt vererek vekil ayarını ele geçiren araç için kurban sayısı.
NAME_POISON_WPAD_VICTIMS: int = 3

# --------------------------------------------------------------------
# Threat Detection: ARP sahteciliği
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Zehirleyen araçlar yanıtı birkaç saniyede bir yineler; bu
# kadar süren sessizlik ayrı olay sayılır.
ARP_SPOOF_IDLE_SECONDS: int = 300
# Yedek sunucunun devreye girip geri çekilmesi 2 değişimdir; 3 gidip gelmedir.
ARP_SPOOF_MIN_CHANGES: int = 3
# Kimsenin sormadığı, tek makineye gönderilen ARP yanıtı. arpspoof bunu 1-2 saniyede bir
# yineler; meşru cihaz kendini duyuracaksa genel duyuru (gratuitous) yapar.
ARP_SPOOF_MIN_UNSOLICITED: int = 10
ARP_REQUEST_ANSWER_SECONDS: int = 5
# Yedek sunucu ortak adresi devralınca en az bu kadar elinde tutar; zehirleyen araç
# (arpspoof 2 sn, ettercap 10 sn) gerçek sahiple çok daha sık yer değiştirir.
ARP_FAILOVER_MIN_HOLD_SECONDS: int = 30

# --------------------------------------------------------------------
# Threat Detection: Sahte IPv6 yönlendirici duyurusu
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. RFC 4861 iki duyuru arasını en çok 1800 saniye yapar; daha uzun
# süredir susan yönlendirici artık ağda değildir ve onunla çelişmek anlamsızdır.
RA_OVERLAP_SECONDS: int = 1800
RA_FLOOD_TIME_WINDOW_SECONDS: int = 10
RA_FLOOD_THRESHOLD: int = 20

# --------------------------------------------------------------------
# Threat Detection: Sahte DHCP sunucusu
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. İki sunucunun yanıtları bu süre içindeyse aynı anda etkin
# sayılırlar; daha uzunu, sunucusu değiştirilmiş ağı saldırı gösterirdi.
ROGUE_DHCP_TIME_WINDOW_SECONDS: int = 3600

# --------------------------------------------------------------------
# Threat Detection: DHCP havuzunu tüketme
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Sıradan bir /24 havuzu 100-250 adrestir; bir dakikada 50 yeni
# makine küçük ağda olağan değildir, büyük ağda sabah açılışı olabilir.
DHCP_STARVE_TIME_WINDOW_SECONDS: int = 60
DHCP_STARVE_MAC_THRESHOLD: int = 50
# Grup biti açık MAC gerçek kartta olmaz; birkaçı bozuk paketten gelebilir.
DHCP_STARVE_INVALID_MAC_COUNT: int = 3

# Bundan küçük sürümler bildirilir. TLS 1.0 ve 1.1 RFC 8996, SSL 3.0 RFC 7568 ile
# kullanımdan kaldırıldı. Yazım, app_layer/tls.py'deki sürüm adlarıyla aynı olmalıdır.
OLD_TLS_MIN_ACCEPTED_VERSION: str = "TLS 1.2"

# Kaydı alan makinenin saati ile sertifikayı veren kurumun saati birkaç saat ayrı
# olabilir; saat dilimi yanlış yazılmış kayıtlar da vardır. TAHMİN, ölçülmedi.
BAD_CERT_CLOCK_TOLERANCE_SECONDS: int = 86_400

# Madencilik havuzları. Liste kısa tutuldu: amaç bütün havuzları saymak değil, zararlı
# yazılımın sık kullandığı büyük ve herkese açık olanları tanımaktır.
# DOĞRULANMADI: adlar bellekten yazıldı; kapanmış havuzlar eski kayıtlar için durur.
CRYPTOMINING_POOL_DOMAINS: tuple[str, ...] = (
    "nanopool.org", "2miners.com", "supportxmr.com", "moneroocean.stream", "hashvault.pro",
    "minexmr.com", "herominers.com", "nicehash.com", "unmineable.com", "f2pool.com",
    "ethermine.org", "c3pool.com", "xmrpool.eu", "dwarfpool.com", "miningpoolhub.com",
)

# HTTP ve TLS'nin olağan sayıldığı portlar. TAHMİN: yaygın web, vekil, geliştirme, posta,
# dizin, veritabanı ve yönetim portları; ölçülmedi. İki liste bilerek ayrıdır:
# 443'te düz HTTP ve 80'de TLS olağan değildir.
ODD_PORT_USUAL_HTTP_PORTS: tuple[int, ...] = (
    80, 81, 591, 631, 3000, 3128, 5000, 5357, 5985, 7547, 8000, 8008, 8080, 8081, 8088, 8090, 8118, 8123,
    8180, 8443, 8880, 8888, 9000, 9080, 9090, 9200,
)
ODD_PORT_USUAL_TLS_PORTS: tuple[int, ...] = (
    20, 21, 25, 110, 143, 389, 443, 465, 563, 587, 636, 853, 989, 990, 993, 995, 1433, 2053, 2083, 2087, 2096,
    3268, 3269, 3389, 4433, 4443, 5061, 5222, 5223, 5228, 5269, 5349, 5432, 5671, 5986, 6443, 6514, 6697, 8443, 8883,
    9443, 10443,
)

# Tor aktarıcılarının geleneksel portları (9001 bağlantı, 9030 dizin). Aktarıcıların çoğu
# 443 de kullanır ve bu portları başka hizmetler de kullanır: yalnız destekleyici iz.
TOR_USUAL_PORTS: tuple[int, ...] = (9001, 9030)

# Uzaktan yönetim programlarının sunucu adları. DOĞRULANMADI: adlar bellekten yazıldı.
# Yeni ad eklenince rules/remote_tools._TOOL_NAMES'e programın adı da yazılmalıdır
# (yazılmazsa raporda alan adı görünür, tests/test_remote_tools.py kırılır).
REMOTE_TOOL_DOMAINS: tuple[str, ...] = (
    "anydesk.com", "teamviewer.com", "rustdesk.com", "screenconnect.com", "splashtop.com", "logmein.com",
    "dwservice.net", "ultraviewer.net", "supremocontrol.com",
    "remotedesktop-pa.googleapis.com", "remoteassistance.support.services.microsoft.com",
)

# --------------------------------------------------------------------
# Threat Detection: Web saldırı aracı izi (şifresiz HTTP)
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. İnternete açık sunucuyu sürekli yüzlerce adres yoklar; bu sayıdan
# çok dış kaynak tek bulguda birleşir. İç kaynaklar her zaman ayrı yazılır.
WEB_TOOL_MAX_EXTERNAL_SOURCES: int = 10

# --------------------------------------------------------------------
# Threat Detection: Web saldırıları (ortak)
# --------------------------------------------------------------------
# Saldırı izinden önce bu kadar kelime varsa iz düz yazının (blog gönderisi,
# yorum, destek kaydı) parçası sayılır: bulgu gizlenmez, önemi LOW olur.
# TAHMİN, ölçülmedi.
WEB_PROSE_WORD_COUNT: int = 12

# --------------------------------------------------------------------
# Threat Detection: Web dizin taraması (şifresiz HTTP)
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Araçlar saniyede onlarca yol dener; bir insanın dakikada 30
# farklı ölü adrese gitmesi beklenmez. Oran, siteyi gezen arama motorunu eler:
# o da ölü bağlantı görür ama sayfaların çoğu vardır.
WEB_SCAN_TIME_WINDOW_SECONDS: int = 60
WEB_SCAN_PATH_THRESHOLD: int = 30
WEB_SCAN_MIN_MISSING_RATIO: float = 0.5

# --------------------------------------------------------------------
# Threat Detection: Web girişinde parola denemesi (şifresiz HTTP)
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Parolasını unutan kişi dakikada birkaç kez dener; 20 insan hızı değildir.
WEB_LOGIN_TIME_WINDOW_SECONDS: int = 60
WEB_LOGIN_ATTEMPT_THRESHOLD: int = 20

# --------------------------------------------------------------------
# Threat Detection: Çalıştırılabilir dosya indirme (şifresiz HTTP)
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Yalnız kendi yazılımını dağıtan güncelleme servisleri. Herkesin dosya
# koyabildiği barındırıcılar (github, dropbox, genel CDN) BİLEREK yoktur.
EXE_DOWNLOAD_KNOWN_SOURCES: tuple[str, ...] = (
    "windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com", "download.microsoft.com",
    "dl.google.com", "gvt1.com", "download.mozilla.org", "ardownload.adobe.com",
)

# --------------------------------------------------------------------
# Threat Detection: SQL enjeksiyonu
# --------------------------------------------------------------------
# 2xx yanıtı alan bu kadar FARKLI deneme HIGH olur. Tek deneme, birinin örnek
# bir enjeksiyonu arama kutusuna yazması olabilir. TAHMİN, ölçülmedi.
SQLI_ACCEPTED_THRESHOLD: int = 3

# --------------------------------------------------------------------
# Threat Detection: Dizin atlama ve hassas dosya
# --------------------------------------------------------------------
# Hassas dosya adı görülmeyen tırmanışta en az `../` sayısı: bir iki basamak
# bozuk bağlantılarda da olur. TAHMİN, ölçülmedi.
TRAVERSAL_MIN_DEPTH: int = 3
# Hepsi reddedilen yoklamada en az farklı dosya sayısı. TAHMİN, ölçülmedi.
SENSITIVE_PROBE_THRESHOLD: int = 3

# --------------------------------------------------------------------
# Threat Detection: Log4Shell
# --------------------------------------------------------------------
# Denemeden sonra hedefin geri bağlantısı bu süre içinde aranır. İfade günlüğe
# yazıldığı anda çalışır; pay, kuyrukta bekleyen günlükler içindir. TAHMİN, ölçülmedi.
LOG4SHELL_CALLBACK_SECONDS: int = 300

# --------------------------------------------------------------------
# Threat Detection: Web shell
# --------------------------------------------------------------------
# Yükleme klasöründeki bir betiğe 2xx alan POST sayısı. Bir iki istek, o klasöre
# konmuş meşru bir işleyici olabilir. TAHMİN, ölçülmedi.
WEBSHELL_UPLOAD_POST_THRESHOLD: int = 3

# --------------------------------------------------------------------
# Threat Detection: Varsayılan SNMP parolası
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Kabul edilen erişimde eşik yoktur, tek yanıt kanıttır. Yanıtsız
# aramada eşik, birkaç kapalı yazıcıyı soran bilgisayara pay bırakır.
SNMP_SEARCH_TIME_WINDOW_SECONDS: int = 300
SNMP_SEARCH_HOST_THRESHOLD: int = 10

# --------------------------------------------------------------------
# Threat Detection: Kerberos parola denemesi
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Windows tek yanlış parolayı birkaç kez gönderebilir; deneme eşiği
# bu yüzden yüksek. On farklı kullanıcının beş dakikada tek adresten yanılması ise
# ancak ortak kullanılan bir sunucuda beklenir.
KERBEROS_LOGIN_TIME_WINDOW_SECONDS: int = 300
KERBEROS_BRUTE_ATTEMPT_THRESHOLD: int = 20
KERBEROS_SPRAY_USER_THRESHOLD: int = 10

# --------------------------------------------------------------------
# Threat Detection: Kerberoasting ve AS-REP roasting
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Bir kullanıcı kısa sürede az sayıda farklı eski servise bağlanır;
# toplama araçları alandaki bütün servis hesaplarını saniyeler içinde ister. Ön kimliği
# kapalı hesap nadir olduğu için onun eşiği daha düşüktür.
KERBEROAST_TIME_WINDOW_SECONDS: int = 300
KERBEROAST_SERVICE_THRESHOLD: int = 5
ASREP_ROAST_USER_THRESHOLD: int = 3

# --------------------------------------------------------------------
# Threat Detection: SMB ile uzaktan komut çalıştırma
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Araçlar programı yazdıktan sonra servisi saniyeler içinde
# oluşturur; pencere yavaş bağlantıda büyük dosyanın kopyalanmasına pay bırakır.
REMOTE_EXEC_TIME_WINDOW_SECONDS: int = 60

# --------------------------------------------------------------------
# Threat Detection: Paylaşımda fidye yazılımı
# --------------------------------------------------------------------
# TAHMİN, ölçülmedi. Aynı tanınmayan ek uzantı olağan işte nadirdir, eşik bu yüzden
# düşüktür. Var olan dosyayı yazmak sık yapılır, eşiği daha yüksektir.
RANSOMWARE_TIME_WINDOW_SECONDS: int = 60
RANSOMWARE_RENAME_THRESHOLD: int = 20
RANSOMWARE_OVERWRITE_THRESHOLD: int = 100
RANSOMWARE_NOTE_FOLDER_THRESHOLD: int = 5

# --------------------------------------------------------------------
# Threat Detection: DNS tüneli
# --------------------------------------------------------------------
DNS_TUNNEL_TIME_WINDOW_SECONDS: int = 60
DNS_TUNNEL_QUERY_COUNT_THRESHOLD: int = 30
# Alt alan adı bu uzunluktaysa veri taşıyor olabilir. Olağan alt alanlar
# ("www", "api", RBL sorgusundaki ters IP) bunun altında kalır.
DNS_TUNNEL_MIN_SUBDOMAIN_LENGTH: int = 20
# Bu uzunlukta kesintisiz bir parça (nokta ve tire arası) kodlanmış veri sayılır. EC2 adları
# ("ec2-52-1-2-3"), IPv6 kara liste sorguları ve okunur sunucu adları kısa parçalardan oluşur.
DNS_TUNNEL_MIN_CHUNK_LENGTH: int = 16
# Alt adlarını yalnız sağlayıcının yönettiği alanlar: saldırgan burada yetkili sunucu
# kuramaz, dolayısıyla veri alamaz.
DNS_TUNNEL_PROVIDER_DOMAINS: tuple[str, ...] = (
    "akadns.net", "akamaiedge.net", "akamaihd.net", "amazonaws.com", "cloudfront.net", "edgekey.net",
    "edgesuite.net", "fbcdn.net", "googleusercontent.com", "googlevideo.com", "gvt1.com", "spamhaus.org",
)
DNS_TUNNEL_SUSPICIOUS_QTYPES: tuple[str, ...] = ("TXT", "NULL", "CNAME")

# Çok parçalı public suffix'ler ("com.tr", "co.uk"). Tam bir Public Suffix
# List DEĞİL; offline çalışabilmek için tutulan küçük, statik bir tablodur.
# Neden gerekli ve kapsanmayan suffix'te ne olur:
# rules/dns_names.compute_base_domain docstring'i.
DNS_TUNNEL_MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset({
    # Türkiye
    "com.tr", "gov.tr", "org.tr", "net.tr", "edu.tr", "web.tr", "info.tr", "gen.tr",
    # Birleşik Krallık
    "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk", "sch.uk",
    # Diğer yaygın ikinci seviye TLD'ler
    "co.jp", "co.kr", "co.in", "co.nz", "co.za", "com.au", "com.br", "com.cn",
    "com.mx", "com.ar", "com.sg", "com.hk",
})

DGA_MIN_LABEL_LENGTH: int = 12
# Entropiye EK olarak aranan yapısal işaretlerden en az biri görülmelidir
# (gerekçe: rules/dns_names.looks_generated).
DGA_MIN_DIGIT_SWITCHES: int = 3  # harf<->rakam geçişi: "x3k9q" -> 4
DGA_MIXED_ENTROPY_THRESHOLD: float = 3.0  # rakam karışık etiketler için
# On dilin sözcüklerinde (ikişer ikişer birleştirilmiş 200.000 ad) seyrek çift oranı en çok
# %0,55 olasılıkla buna ulaşır; 16 rastgele harfte %92.
DGA_MIN_RARE_PAIR_RATIO: float = 0.3
# Bu kadar farklı ad görülmeden bulgu MEDIUM'da kalır.
DGA_HIGH_SEVERITY_DOMAIN_COUNT: int = 3

# --------------------------------------------------------------------
# Threat Intelligence
# --------------------------------------------------------------------
# 1. Threat Intelligence Timeout
THREAT_INTEL_REQUEST_TIMEOUT_SECONDS = 3

# 2. Retry Ayarları
THREAT_INTEL_MAX_RETRIES = 1
THREAT_INTEL_BACKOFF_FACTOR_SECONDS = 1
THREAT_INTEL_RETRY_STATUS_CODES = (
    429,
    500,
    502,
    503,
    504,
)

# Sunucunun `Retry-After` ile isteyebileceği en uzun bekleme. Sınırsızken tek bir
# yanıt (urllib3'ün kendi üst sınırı 6 saat) analizi o süre boyunca kilitliyordu.
THREAT_INTEL_RETRY_AFTER_MAX_SECONDS = 5

# Bir analizde sorgulanacak azami IP sayısı. Sahte kaynaklı bir flood kaydında
# 347 bin genel IP ölçüldü; sınırsız sorgu kotayı bitirir ve günler sürerdi.
# Hangi IP'lerin önce sorulduğu: analysis._prioritize_ips.
THREAT_INTEL_MAX_IPS = 100

# Bu süre dolunca YENİ IP sorgusu başlatılmaz; başlamış olanlar tamamlanır.
THREAT_INTEL_TIME_BUDGET_SECONDS = 120

# 3. HTTP Session Pool
THREAT_INTEL_POOL_CONNECTIONS = 10
THREAT_INTEL_POOL_MAXSIZE = 10
THREAT_INTEL_ALLOWED_METHODS = (
    "GET",
    "POST",
)

# 4. API Base URL'leri
VIRUSTOTAL_BASE_URL = "https://www.virustotal.com/api/v3"
ABUSEIPDB_BASE_URL = "https://api.abuseipdb.com/api/v2"
OTX_BASE_URL = "https://otx.alienvault.com/api/v1"

# 5. Provider Ayarları
ABUSEIPDB_MAX_AGE_DAYS = 90
OTX_MAX_CATEGORY_COUNT = 20

# --------------------------------------------------------------------
# "Zararlı" hükmü için sağlayıcı eşikleri
# --------------------------------------------------------------------
# Bu eşikler daha önce yoktu; her sağlayıcı için ölçüt "sıfırdan büyük"tü.
# Sonuç, gerçek bir capture üzerinde ölçüldü ve savunulamazdı: GitHub Pages
# (185.199.111.153) ve sıradan bir AWS adresi, raporda "ZARARLI -- yanıt veren
# 3 sağlayıcının tamamı zararlı dedi" damgası alıyordu. Ham veriye bakınca
# VirusTotal'de ~94 motordan YALNIZCA 1-2'sinin işaretlediği, AbuseIPDB
# skorunun 20/100 olduğu görülüyordu.
#
# Adli bir raporda bu, projenin baştan beri kaçındığı hatanın AYNADAKİ
# görüntüsüdür: "yanıt verememeyi temiz saymak" ne kadar zararlıysa,
# tek bir düşük kaliteli motorun işaretini "zararlı" ilan etmek de o kadar
# zararlıdır -- analistin güvenini yanlış yöne yıkar ve gerçek bulguları
# gürültüye boğar.
#
# HAM SKOR HER ZAMAN KORUNUR: eşiğin altında kalan bir sinyal raporda yine
# görünür (ör. "temiz (ham skor: 2)"), yalnızca "zararlı" HÜKMÜ verilmez.
# Karar analistindir; araç kanıtı gizlemez, sadece abartmaz.

# VirusTotal: kaç antivirüs motorunun "malicious" dediği. 1-2 motor, özellikle
# CDN ve paylaşımlı barındırma adreslerinde rutin yanlış pozitiftir.
VIRUSTOTAL_MALICIOUS_ENGINE_THRESHOLD = 3

# AbuseIPDB: 0-100 arası GÜVEN yüzdesi (rapor sayısı değil). AbuseIPDB'nin
# kendi dokümantasyonu 25'in altındaki skorları düşük güven olarak niteler.
ABUSEIPDB_MALICIOUS_SCORE_THRESHOLD = 25

# OTX: IP'yi içeren pulse (topluluk raporu) sayısı. Pulse'lar araştırma
# derlemelerini de içerir ("tüm Cloudflare aralıkları" gibi listeler),
# dolayısıyla tek bir pulse zararlılık kanıtı değildir.
OTX_MALICIOUS_PULSE_THRESHOLD = 3

# AbuseIPDB'nin "reports[].categories" alanındaki sabit sayısal kategori
# kodlarının insan tarafından okunabilir karşılıkları (bkz. AbuseIPDB API
# dokümantasyonu / https://www.abuseipdb.com/categories). Bu liste
# AbuseIPDB tarafında zaman zaman güncellenebilir; haritada olmayan bir
# kod threat_intel.py tarafında "UNKNOWN_<id>" olarak korunur, asla
# sessizce kaybolmaz.
ABUSEIPDB_CATEGORY_MAP: dict[int, str] = {
    1: "DNS Compromise",
    2: "DNS Poisoning",
    3: "Fraud Orders",
    4: "DDoS Attack",
    5: "FTP Brute-Force",
    6: "Ping of Death",
    7: "Phishing",
    8: "Fraud VoIP",
    9: "Open Proxy",
    10: "Web Spam",
    11: "Email Spam",
    12: "Blog Spam",
    13: "VPN IP",
    14: "Port Scan",
    15: "Hacking",
    16: "SQL Injection",
    17: "Spoofing",
    18: "Brute-Force",
    19: "Bad Web Bot",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH",
    23: "IoT Targeted",
}

# 6. Environment Variable İsimleri
VIRUSTOTAL_API_KEY_ENV = "VT_API_KEY"
ABUSEIPDB_API_KEY_ENV = "ABUSEIPDB_API_KEY"
OTX_API_KEY_ENV = "OTX_API_KEY"


TIMELINE_BUCKET_SECONDS = 1

# Zaman çizelgesi tablosu, uzun yakalamalarda (örn. saniye başına 1 bucket
# ile 5+ dakikalık capture) yüzlerce satıra çıkabilir. Grafik
# ayrıca dilimlenir; tablo ise analist okunabilirliği için bu satır
# sayısını aşarsa otomatik olarak daha geniş zaman dilimlerine (bucket'lara)
# yeniden örneklenir (bkz. charts.ChartBuilder._build_timeline_table).
TIMELINE_TABLE_MAX_ROWS = 40
# Zaman grafiğindeki azami nokta sayısı; daha uzun capture'larda dilim genişler.
TIMELINE_CHART_MAX_POINTS = 600

SUPPORTED_EXTENSIONS = (".pcap", ".pcapng", ".cap")

# Kırpılmış (tcpdump -s 64) paketlerin payı bunu aşınca rapora not düşülür. Yükü okuyan
# kurallar o paketlerde susar; tek tük kırpılmış paket (büyük boşaltma çerçevesi) sıradandır.
SNAPPED_PACKET_NOTE_RATIO: float = 0.05
# Kalanı hiç gelmeyen IP parçasını alıcı da atar; gerçek bir günlük kayıtta 4 / 373.000 pakette
# görüldü. Pay bunu aşarsa yakalama paket kaybetmiştir ve rapora not düşülür.
INCOMPLETE_FRAGMENT_NOTE_RATIO: float = 0.01

# --------------------------------------------------------------------
# Büyük capture uyarı eşiği
# --------------------------------------------------------------------
# Ayrıştırma akış halinde (RawPcapReader) yapılır, ancak üretilen PacketInfo
# nesnelerinin TAMAMI bellekte tutulur; tespit kuralları capture'ın bütününe
# bakabilmek zorunda olduğu için. Ölçüm (300 bin paket, gerçekçi IP
# çeşitliliği): paket başına ~291 bayt, tespit sırasında zirve ~480 bayt.
#
# Bellek paket SAYISIYLA orantılıdır, dosya boyutuyla DEĞİL. Bu ayrım uyarının
# nasıl yazıldığını belirler, çünkü iki uç arasındaki fark çok büyüktür:
#
#   - 64 baytlık minimum paketlerden oluşan bir dosyada MB başına ~16.000 paket
#     vardır; paket başına ~300 bayt ile dosya boyutunun ~5 KATI bellek gerekir.
#   - Ölçüm (1,3 GB'lık gerçek capture, ortalama paket ~5,7 KB): 236.843 paket,
#     dört çıktı biçimiyle zirve 269 MB RSS -- yani dosya boyutunun ~0,21 KATI.
#
# Tek bir çarpanla "X MB gerekecek" demek bu yüzden yanıltıcıdır: kötümser uç,
# büyük paketli capture'larda gerçek kullanımın 30 katından fazlasını gösterip
# analisti dosyayı gereksiz yere bölmeye iter. Uyarı bu nedenle tek bir sayı
# değil, "paket boyutuna göre şu aralıkta" bilgisi verir (bkz.
# parser._warn_if_large).
#
# Eşik aşıldığında analiz hiçbir koşulda REDDEDİLMEZ -- meşru büyük bir delili
# işlemeyi reddetmek adli bir araçta kabul edilemez; amaç yalnızca, süreç OOM
# ile kesilirse analistin sebebini bilmesidir.
LARGE_CAPTURE_WARNING_BYTES = 500 * 1024 * 1024  # 500 MB
# Minimum boyutlu (64 bayt) paketlerden oluşan capture için üst sınır.
LARGE_CAPTURE_WORST_CASE_MEMORY_FACTOR = 5
# 1,3 GB'lık gerçek bir capture üzerinde ölçülen tipik oran (ortalama ~5,7 KB
# paket). Alt sınır olarak değil, "büyük paketli capture'larda beklenen"
# değer olarak sunulur.
LARGE_CAPTURE_TYPICAL_MEMORY_FACTOR = 0.21

PROTOCOL_MAP = {
    1: "ICMP",
    2: "IGMP",
    4: "IP-in-IP",
    6: "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    88: "EIGRP",
    89: "OSPF",
    97: "EtherIP",
    103: "PIM",
    112: "VRRP",
    115: "L2TPv3",
    132: "SCTP",
    137: "MPLS-in-IP",
}

DNS_QTYPE_MAP = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
}

# Bir paketin inanılabilir azami boyutu. TSO/BIG TCP çerçeveleri 64 KB'ı aşabilir;
# bunun üstündeki `wirelen` bozuk kayıt sayılır (bkz. parser._plausible_wire_length).
MAX_PLAUSIBLE_WIRE_LENGTH: int = 1024 * 1024

UNKNOWN_PROTOCOL = "OTHER"
DEFAULT_FLAGS = "NONE"

# Eşik, sabit bir zaman penceresi İÇİNDE aşılması gereken byte miktarıdır;
# pencerenin neden şart olduğu: rules/exfiltration.detect_exfiltration.
EXFILTRATION_TIME_WINDOW_SECONDS: int = 300
EXFILTRATION_THRESHOLD = 50 * 1024 * 1024
LONG_DOMAIN_LENGTH = 50
DGA_ENTROPY_THRESHOLD = 3.5

# Rapor dosya adı reporter.py tarafından kaynak capture'ın adından türetilir
# (`<stem>_<özet>_report.html`), bu yüzden burada sabit bir rapor adı tutulmaz.
DEFAULT_LOG_NAME = "analysis.log"

# --------------------------------------------------------------------
# Rapora yazılan ayarlar
# --------------------------------------------------------------------
# Sonucu belirleyen her eşik burada listelenir ve analizde kullanılan değeri
# rapora yazılır: aynı capture iki ayrı sonuç verdiğinde farkın eşikten mi
# geldiği, rapora bakarak anlaşılabilmelidir. Kuralların okuduğu bir ayar
# listede yoksa tests/test_config.py kırılır.
_REPORTED_SETTINGS: dict[str, str] = {
    "PORT_SCAN_PORT_THRESHOLD": "Port taraması: farklı port sayısı",
    "PORT_SCAN_TIME_WINDOW_SECONDS": "Port taraması: zaman penceresi (sn)",
    "EPHEMERAL_PORT_MIN": "Geçici (ephemeral) port aralığının başlangıcı",
    "SYN_SCAN_PORT_THRESHOLD": "SYN taraması: farklı port sayısı",
    "SYN_SCAN_TIME_WINDOW_SECONDS": "SYN taraması: zaman penceresi (sn)",
    "HOST_SWEEP_HOST_THRESHOLD": "Yatay tarama: farklı host sayısı",
    "HOST_SWEEP_TIME_WINDOW_SECONDS": "Yatay tarama: zaman penceresi (sn)",
    "SYN_FLOOD_PACKET_THRESHOLD": "SYN flood: paket sayısı",
    "SYN_FLOOD_TIME_WINDOW_SECONDS": "SYN flood: zaman penceresi (sn)",
    "ICMP_FLOOD_PACKET_THRESHOLD": "ICMP flood: paket sayısı",
    "UDP_FLOOD_PACKET_THRESHOLD": "UDP flood: paket sayısı",
    "UDP_FLOOD_TIME_WINDOW_SECONDS": "UDP flood: zaman penceresi (sn)",
    "UDP_FLOOD_MAX_REPLY_RATIO": "UDP flood: en yüksek yanıt oranı",
    "TRACEROUTE_UDP_FIRST_PORT": "Port taraması: traceroute aralığının başı (UDP)",
    "TRACEROUTE_UDP_LAST_PORT": "Port taraması: traceroute aralığının sonu (UDP)",
    "UDP_ONE_WAY_PORTS": "UDP flood: yanıtsız olması olağan portlar",
    "UDP_ONE_WAY_PACKET_LIMIT": "UDP flood: tek yönlü akışta LOW sınırı (paket)",
    "SYN_SCAN_MAX_PROBES_PER_PORT": "SYN flood: taramada port başına en çok deneme",
    "SPOOFED_FLOOD_MIN_SOURCES": "Sahte kaynaklı sel: en az kaynak sayısı",
    "ICMP_FLOOD_TIME_WINDOW_SECONDS": "ICMP flood: zaman penceresi (sn)",
    "FLOW_TCP_IDLE_SECONDS": "Akış: TCP sessizlik süresi (sn)",
    "FLOW_UDP_IDLE_SECONDS": "Akış: UDP sessizlik süresi (sn)",
    "LOGIN_BURST_CONNECTION_THRESHOLD": "Oturum denemesi: bağlantı sayısı",
    "LOGIN_BURST_TIME_WINDOW_SECONDS": "Oturum denemesi: zaman penceresi (sn)",
    "LOGIN_BURST_PORTS": "Oturum denemesi: izlenen portlar",
    "BEACON_MIN_CONNECTIONS": "Düzenli bağlantı: en az bağlantı sayısı",
    "BEACON_MIN_INTERVAL_SECONDS": "Düzenli bağlantı: en kısa ortanca aralık (sn)",
    "BEACON_INTERVAL_TOLERANCE": "Düzenli bağlantı: aralık toleransı",
    "BEACON_MIN_REGULAR_RATIO": "Düzenli bağlantı: en az düzenli aralık oranı",
    "BEACON_PARALLEL_SECONDS": "Düzenli bağlantı: paralel sayılma süresi (sn)",
    "BEACON_KNOWN_SERVICES": "Düzenli bağlantı: bilinen servisler (INFO)",
    "SPAM_SERVER_THRESHOLD": "Spam gönderimi: farklı posta sunucusu sayısı",
    "SPAM_TIME_WINDOW_SECONDS": "Spam gönderimi: zaman penceresi (sn)",
    "STEALTH_SCAN_PORT_THRESHOLD": "Gizli tarama: farklı port sayısı",
    "STEALTH_SCAN_TIME_WINDOW_SECONDS": "Gizli tarama: zaman penceresi (sn)",
    "PING_SWEEP_HOST_THRESHOLD": "Ping ile keşif: farklı host sayısı",
    "PING_SWEEP_TIME_WINDOW_SECONDS": "Ping ile keşif: zaman penceresi (sn)",
    "P2P_HOST_THRESHOLD": "P2P: farklı dış adres sayısı",
    "P2P_PORT_THRESHOLD": "P2P: farklı hedef port sayısı",
    "P2P_MIN_UNANSWERED_RATIO": "P2P: en az yanıtsız adres oranı",
    "P2P_TIME_WINDOW_SECONDS": "P2P: zaman penceresi (sn)",
    "P2P_IGNORED_PORTS": "P2P: sayılmayan portlar",
    "ICMP_TUNNEL_SIZE_THRESHOLD": "ICMP tüneli: farklı yanıt boyu sayısı",
    "ICMP_TUNNEL_REPLY_THRESHOLD": "ICMP tüneli: uyumsuz yanıt sayısı",
    "ICMP_TUNNEL_TIME_WINDOW_SECONDS": "ICMP tüneli: zaman penceresi (sn)",
    "ICMP_TUNNEL_REPLY_TIMEOUT_SECONDS": "ICMP tüneli: yanıt bekleme süresi (sn)",
    "EXPOSED_DATABASE_PORTS": "Dışarıya açık veritabanı: izlenen portlar",
    "EXPOSED_REMOTE_PORTS": "Dışarıya açık uzak erişim: izlenen portlar",
    "LATERAL_HOST_THRESHOLD": "İç ağda yayılma: farklı iç makine sayısı",
    "LATERAL_TIME_WINDOW_SECONDS": "İç ağda yayılma: zaman penceresi (sn)",
    "LATERAL_PORTS": "İç ağda yayılma: izlenen portlar",
    "LOGIN_ATTEMPT_MAX_DURATION_SECONDS": "Oturum denemesi: kısa sayılan en uzun bağlantı (sn)",
    "SSH_BURST_CONNECTION_THRESHOLD": "Kısa SSH denemesi: bağlantı sayısı",
    "SSH_BURST_TIME_WINDOW_SECONDS": "Kısa SSH denemesi: zaman penceresi (sn)",
    "SSH_ATTEMPT_MIN_SENT_BYTES": "Kısa SSH denemesi: en az giden bayt",
    "SSH_ATTEMPT_MAX_SENT_BYTES": "Kısa SSH denemesi: en çok giden bayt",
    "LOGIN_SPRAY_SOURCE_THRESHOLD": "Dağıtık oturum denemesi: farklı kaynak sayısı",
    "LOGIN_SPRAY_MAX_SENT_BYTES": "Dağıtık oturum denemesi: en çok giden bayt",
    "LOGIN_SPRAY_SSH_MAX_SENT_BYTES": "Dağıtık oturum denemesi: SSH'ta en çok giden bayt",
    "SLOW_EXFIL_THRESHOLD_BYTES": "Yavaş veri sızdırma: gönderilen bayt",
    "SLOW_EXFIL_TIME_WINDOW_SECONDS": "Yavaş veri sızdırma: zaman penceresi (sn)",
    "SLOW_EXFIL_MIN_SENT_RATIO": "Yavaş veri sızdırma: en az giden/gelen oranı",
    "AMPLIFICATION_SERVER_THRESHOLD": "Yansıtma: farklı sunucu sayısı",
    "AMPLIFICATION_MIN_BYTES": "Yansıtma: en az toplam bayt",
    "AMPLIFICATION_TIME_WINDOW_SECONDS": "Yansıtma: zaman penceresi (sn)",
    "AMPLIFICATION_SAME_PORT_MIN_BYTES": "Yansıtma: aynı porttan gelen en küçük yanıt (bayt)",
    "AMPLIFICATION_PORTS": "Yansıtma: izlenen kaynak portlar",
    "TCP_FLOOD_PACKET_THRESHOLD": "TCP flood: bağlantısız paket sayısı",
    "TCP_FLOOD_TIME_WINDOW_SECONDS": "TCP flood: zaman penceresi (sn)",
    "SLOWLORIS_CONNECTION_THRESHOLD": "Slowloris: eşzamanlı bağlantı sayısı",
    "SLOWLORIS_MIN_DURATION_SECONDS": "Slowloris: en kısa bağlantı süresi (sn)",
    "SLOWLORIS_MAX_REPLY_BYTES": "Slowloris: en çok yanıt verisi (bayt)",
    "SLOWLORIS_MAX_SENT_BYTES_PER_SECOND": "Slowloris: en yüksek gönderim hızı (bayt/sn)",
    "SLOWLORIS_PORTS": "Slowloris: izlenen web portları",
    "FAILED_TCP_ATTEMPT_THRESHOLD": "Başarısız TCP: deneme sayısı",
    "FAILED_TCP_TIME_WINDOW_SECONDS": "Başarısız TCP: zaman penceresi (sn)",
    "FAILED_TCP_HANDSHAKE_TIMEOUT_SECONDS": "Başarısız TCP: SYN-ACK bekleme süresi (sn)",
    "DNS_TUNNEL_QUERY_COUNT_THRESHOLD": "DNS tüneli: sorgu sayısı",
    "DNS_TUNNEL_TIME_WINDOW_SECONDS": "DNS tüneli: zaman penceresi (sn)",
    "DNS_TUNNEL_MIN_SUBDOMAIN_LENGTH": "DNS tüneli: en kısa alt alan adı (karakter)",
    "DNS_TUNNEL_MIN_CHUNK_LENGTH": "DNS tüneli: en kısa kodlanmış parça (karakter)",
    "DNS_TUNNEL_PROVIDER_DOMAINS": "DNS tüneli: sayılmayan sağlayıcı alanları",
    "DNS_TUNNEL_SUSPICIOUS_QTYPES": "DNS tüneli: şüpheli kayıt tipleri",
    "DNS_TUNNEL_MULTI_LABEL_SUFFIXES": "DNS tüneli: çok parçalı alan adı sonekleri",
    "LONG_DOMAIN_LENGTH": "Uzun alan adı: karakter sayısı",
    "DGA_MIN_LABEL_LENGTH": "DGA: en kısa etiket (karakter)",
    "DGA_ENTROPY_THRESHOLD": "DGA: entropi",
    "DGA_MIXED_ENTROPY_THRESHOLD": "DGA: entropi (rakam karışık etiket)",
    "DGA_MIN_DIGIT_SWITCHES": "DGA: harf-rakam geçişi",
    "DGA_MIN_RARE_PAIR_RATIO": "DGA: seyrek harf çifti oranı",
    "DGA_HIGH_SEVERITY_DOMAIN_COUNT": "DGA: HIGH önem için farklı ad sayısı",
    "EXFILTRATION_THRESHOLD": "Veri sızdırma: aktarılan bayt",
    "EXFILTRATION_TIME_WINDOW_SECONDS": "Veri sızdırma: zaman penceresi (sn)",
    "MAX_PLAUSIBLE_WIRE_LENGTH": "İnanılır en büyük paket (bayt)",
    "VIRUSTOTAL_MALICIOUS_ENGINE_THRESHOLD": "VirusTotal: zararlı diyen motor sayısı",
    "ABUSEIPDB_MALICIOUS_SCORE_THRESHOLD": "AbuseIPDB: güven skoru (0-100)",
    "ABUSEIPDB_MAX_AGE_DAYS": "AbuseIPDB: dikkate alınan rapor yaşı (gün)",
    "OTX_MALICIOUS_PULSE_THRESHOLD": "AlienVault OTX: pulse sayısı",
    "THREAT_INTEL_MAX_IPS": "Tehdit istihbaratı: sorgulanacak azami IP",
    "THREAT_INTEL_TIME_BUDGET_SECONDS": "Tehdit istihbaratı: süre sınırı (sn)",
    "NXDOMAIN_DOMAIN_THRESHOLD": "Var olmayan alan adı: farklı ad sayısı",
    "NXDOMAIN_TIME_WINDOW_SECONDS": "Var olmayan alan adı: zaman penceresi (sn)",
    "DNS_REBIND_TIME_WINDOW_SECONDS": "DNS yeniden bağlama: zaman penceresi (sn)",
    "DNS_REBIND_SHARED_DOMAIN_COUNT": "DNS yeniden bağlama: engelleme sayfası için farklı ad sayısı",
    "DNS_SPOOF_REPLY_SECONDS": "Sahte DNS yanıtı: yanıt bekleme süresi (sn)",
    "DNS_SPOOF_HIGH_CONFLICT_COUNT": "Sahte DNS yanıtı: HIGH önem için iç adrese yönlendirilen sorgu sayısı",
    "DNS_SPOOF_GUESS_WINDOW_SECONDS": "DNS numara tahmini: zaman penceresi (sn)",
    "DNS_SPOOF_WRONG_ID_THRESHOLD": "DNS numara tahmini: farklı yanlış numara sayısı",
    "NAME_POISON_MDNS_NAME_THRESHOLD": "Ad zehirleme: üstlenilen farklı mDNS adı sayısı",
    "NAME_POISON_WPAD_VICTIMS": "Ad zehirleme: wpad yanıtı alan makine sayısı",
    "NAME_POISON_NAME_THRESHOLD": "Ad zehirleme: üstlenilen farklı ad sayısı",
    "NAME_POISON_TIME_WINDOW_SECONDS": "Ad zehirleme: zaman penceresi (sn)",
    "ARP_SPOOF_IDLE_SECONDS": "ARP sahteciliği: olayları ayıran sessizlik (sn)",
    "ARP_SPOOF_MIN_UNSOLICITED": "ARP sahteciliği: en az sorulmadan gönderilen yanıt",
    "ARP_REQUEST_ANSWER_SECONDS": "ARP sahteciliği: sorunun yanıtı bekleme süresi (sn)",
    "ARP_FAILOVER_MIN_HOLD_SECONDS": "ARP sahteciliği: yedek sunucunun adresi elinde tuttuğu en kısa süre (sn)",
    "ARP_SPOOF_MIN_CHANGES": "ARP sahteciliği: en az MAC değişimi",
    "RA_OVERLAP_SECONDS": "Yönlendirici duyurusu: birlikte etkin sayılma süresi (sn)",
    "RA_FLOOD_THRESHOLD": "Yönlendirici duyurusu seli: farklı kimlik sayısı",
    "RA_FLOOD_TIME_WINDOW_SECONDS": "Yönlendirici duyurusu seli: zaman penceresi (sn)",
    "ROGUE_DHCP_TIME_WINDOW_SECONDS": "Sahte DHCP: birlikte etkin sayılma süresi (sn)",
    "DHCP_STARVE_MAC_THRESHOLD": "DHCP tüketme: farklı donanım adresi sayısı",
    "DHCP_STARVE_TIME_WINDOW_SECONDS": "DHCP tüketme: zaman penceresi (sn)",
    "DHCP_STARVE_INVALID_MAC_COUNT": "DHCP tüketme: HIGH önem için geçersiz donanım adresi sayısı",
    "OLD_TLS_MIN_ACCEPTED_VERSION": "Eski TLS: kabul edilen en düşük sürüm",
    "BAD_CERT_CLOCK_TOLERANCE_SECONDS": "Sorunlu sertifika: saat farkı payı (sn)",
    "CRYPTOMINING_POOL_DOMAINS": "Kripto madenciliği: izlenen havuz alan adları",
    "ODD_PORT_USUAL_HTTP_PORTS": "Alışılmadık port: HTTP için olağan portlar",
    "ODD_PORT_USUAL_TLS_PORTS": "Alışılmadık port: TLS için olağan portlar",
    "TOR_USUAL_PORTS": "Tor: destekleyici sayılan portlar",
    "REMOTE_TOOL_DOMAINS": "Uzaktan yönetim programı: izlenen alan adları",
    "WEB_TOOL_MAX_EXTERNAL_SOURCES": "Web aracı: ayrı yazılan en çok dış kaynak",
    "WEB_PROSE_WORD_COUNT": "Web saldırısı: düz yazı sayılan önceki kelime sayısı",
    "WEB_SCAN_PATH_THRESHOLD": "Web taraması: farklı ve bulunamayan yol sayısı",
    "WEB_SCAN_TIME_WINDOW_SECONDS": "Web taraması: zaman penceresi (sn)",
    "WEB_SCAN_MIN_MISSING_RATIO": "Web taraması: en az bulunamayan yol oranı",
    "WEB_LOGIN_ATTEMPT_THRESHOLD": "Web parola denemesi: istek sayısı",
    "WEB_LOGIN_TIME_WINDOW_SECONDS": "Web parola denemesi: zaman penceresi (sn)",
    "EXE_DOWNLOAD_KNOWN_SOURCES": "Program indirme: bilinen güncelleme servisleri (INFO)",
    "SQLI_ACCEPTED_THRESHOLD": "SQL enjeksiyonu: HIGH için 2xx alan farklı deneme sayısı",
    "TRAVERSAL_MIN_DEPTH": "Dizin atlama: hassas dosya görülmeyen tırmanışta en az basamak",
    "SENSITIVE_PROBE_THRESHOLD": "Hassas dosya yoklaması: reddedilen farklı dosya sayısı",
    "LOG4SHELL_CALLBACK_SECONDS": "Log4Shell: geri bağlantının arandığı süre (sn)",
    "WEBSHELL_UPLOAD_POST_THRESHOLD": "Web shell: yükleme klasöründeki betiğe POST sayısı",
    "SNMP_SEARCH_HOST_THRESHOLD": "SNMP parolası araması: yanıtsız adres sayısı",
    "SNMP_SEARCH_TIME_WINDOW_SECONDS": "SNMP parolası araması: zaman penceresi (sn)",
    "KERBEROS_BRUTE_ATTEMPT_THRESHOLD": "Kerberos parola denemesi: yanlış parola sayısı",
    "KERBEROS_SPRAY_USER_THRESHOLD": "Kerberos parola püskürtme: farklı kullanıcı sayısı",
    "KERBEROS_LOGIN_TIME_WINDOW_SECONDS": "Kerberos parola denemesi: zaman penceresi (sn)",
    "KERBEROAST_SERVICE_THRESHOLD": "Kerberoasting: RC4 bileti alınan farklı servis sayısı",
    "ASREP_ROAST_USER_THRESHOLD": "AS-REP roasting: farklı kullanıcı sayısı",
    "KERBEROAST_TIME_WINDOW_SECONDS": "Kerberoasting: zaman penceresi (sn)",
    "REMOTE_EXEC_TIME_WINDOW_SECONDS": "Uzaktan komut çalıştırma: zaman penceresi (sn)",
    "RANSOMWARE_RENAME_THRESHOLD": "Fidye yazılımı: aynı ek uzantıyı alan dosya sayısı",
    "RANSOMWARE_OVERWRITE_THRESHOLD": "Fidye yazılımı: yazmak için açılan dosya sayısı",
    "RANSOMWARE_NOTE_FOLDER_THRESHOLD": "Fidye yazılımı: notun bulunduğu klasör sayısı",
    "RANSOMWARE_TIME_WINDOW_SECONDS": "Fidye yazılımı: zaman penceresi (sn)",
}


def current_settings() -> dict[str, Any]:
    """Sonucu belirleyen ayarların ŞU ANKİ değerlerini döndürür (ad -> değer)."""
    values = {name: globals()[name] for name in _REPORTED_SETTINGS}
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
    return _REPORTED_SETTINGS.get(name, name)
