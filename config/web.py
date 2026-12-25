# config/web.py
"""Şifresiz HTTP isteklerine bakan kuralların eşikleri."""
# Aşağıdaki kurallarda "TAHMİN, ölçülmedi" eşiğin üst sınırının aranmadığını söyler. Bu değerlerle
# ölçülen normal kayıtların hiçbiri LOW üstü bulgu üretmedi (README, Known limitations).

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
