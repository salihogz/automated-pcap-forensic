# config/traffic.py
"""Tarama, sel, tünel ve oturum denemesi gibi trafik biçimine bakan kuralların eşikleri."""
# --------------------------------------------------------------------
# Threat Detection: Port Scan
# --------------------------------------------------------------------
# Aynı kaynak IP'nin (src_ip), aynı hedef IP'ye (dst_ip),
# belirtilen zaman penceresi içerisinde erişmeye çalıştığı benzersiz
# hedef port sayısı bu eşiği aşarsa Port Scan olarak değerlendirilir.
PORT_SCAN_TIME_WINDOW_SECONDS: int = 60
PORT_SCAN_PORT_THRESHOLD: int = 15
# Hız eşiğinin altında kalan taramalar yalnız YANITSIZ kalan bağlantılarla ve LOW olarak bildirilir:
# tek kaynağın bir saatte denediği portlar ile birçok kaynağın birlikte denediği portlar.
PORT_SCAN_SLOW_PORT_THRESHOLD: int = 30
PORT_SCAN_SLOW_TIME_WINDOW_SECONDS: int = 3600
PORT_SCAN_DISTRIBUTED_PORT_THRESHOLD: int = 50
PORT_SCAN_DISTRIBUTED_SOURCE_THRESHOLD: int = 5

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
# Süre sınırı olmasa aynı 4'lü sonradan yeniden kullanıldığında ikinci bağlantının SYN-ACK'i,
# saatler önceki YANITSIZ bir SYN'i yanıtlanmış gösterirdi; baştaki başarılı bir bağlantı da
# sonraki başarısızlığı gizlerdi. 10 saniye uydu bağlantısı için bile cömerttir, ama port
# yeniden kullanımından kısadır.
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

# Yanıtlanıp hemen RST ile kapatılan (yük dengeleyicinin sağlık denetimi) ya da sunucu yönü hiç
# yakalanmamış bağlantıların SYN'leri bu katın altında LOW kalır; üstündeki hiçbir denetim olağan değildir.
SYN_FLOOD_EXPLAINED_FACTOR: int = 10

# traceroute her sondada UDP hedef portunu bir artırır; yoldaki yönlendiriciler "süre doldu" diye
# yanıtlıyorsa bu aralık port taraması sayılmaz, yanıtlamıyorsa bulgu LOW'dur.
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
# FTP, SSH, Telnet, POP3, MSSQL, FTP, SSH, MySQL, RDP, VNC, SSH
LOGIN_BURST_PORTS: tuple[int, ...] = (21, 22, 23, 110, 1433, 2121, 2222, 3306, 3389, 5900, 22222)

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
# Bu oranla 10 arası LOW'dur. Görüntülü görüşmede iki yön birbirine yakındır; 4 kat fark onu dışarıda bırakır.
SLOW_EXFIL_WEAK_SENT_RATIO: int = 4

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

# Eşik, sabit bir zaman penceresi İÇİNDE aşılması gereken byte miktarıdır;
# pencerenin neden şart olduğu: rules/exfiltration.detect_exfiltration.
EXFILTRATION_TIME_WINDOW_SECONDS: int = 300
EXFILTRATION_THRESHOLD = 50 * 1024 * 1024
# Yedekleme, bulut eşitlemesi ve video yükleme bu portlardan gider: 2 dakikada 60 MB'lık bir HTTPS
# yüklemesi CRITICAL sayılıyordu. Yalnız hacim varsa bulgu MEDIUM'dur, silinmez: saldırgan da 443'ü seçer.
EXFILTRATION_USUAL_PORTS: tuple[int, ...] = (22, 443)
