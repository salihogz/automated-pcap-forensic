# config/intel.py
"""Threat Intelligence sorgularının sınırları, adresleri ve hüküm eşikleri."""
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
