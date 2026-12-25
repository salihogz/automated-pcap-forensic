# config/dns.py
"""DNS tüneli ve üretilmiş alan adı kurallarının eşikleri."""
# --------------------------------------------------------------------
# Threat Detection: DNS tüneli
# --------------------------------------------------------------------
DNS_TUNNEL_TIME_WINDOW_SECONDS: int = 60
DNS_TUNNEL_QUERY_COUNT_THRESHOLD: int = 30
# Veri birçok alana bölünmüşse istemcinin bütün alanlarda sorduğu farklı ad (LOW).
DNS_TUNNEL_SPREAD_QUERY_THRESHOLD: int = 60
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

LONG_DOMAIN_LENGTH = 50
DGA_ENTROPY_THRESHOLD = 3.5
