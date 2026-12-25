# config/capture.py
"""Kaydı okuma, zaman çizelgesi ve protokol adları."""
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
