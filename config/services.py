# config/services.py
"""Yerel ağ, TLS, madencilik ve Windows servislerine bakan kuralların eşikleri."""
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
