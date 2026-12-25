# modules/rules/dns_names.py
"""DNS kurallarının ortak ad çözümlemesi: temel alan adı, entropi, altyapı adları."""
import math
import re
from collections import defaultdict
from collections.abc import Iterable
from itertools import pairwise
from typing import Any

import config
from modules.models import PacketInfo

_VOWELS = frozenset("aeiouy")
# Doğal dilde başka bir sessizle yan yana nadiren gelen harfler.
_RARE_CONSONANTS = frozenset("jqxzvw")

# Ters DNS (in-addr.arpa / ip6.arpa) adında bulunması normal olan etiketler:
# sekizli ve RFC 2317 aralıkları ("0-25"), IPv6 yarım baytı ("f") ve DNS-SD gezinme
# adları ("lb._dns-sd._udp"). Başka bir etiket, bölgenin veri taşımak için
# kötüye kullanıldığını gösterebilir ve muaf TUTULMAZ.
_REVERSE_LABEL = re.compile(r"^(?:\d{1,3}(?:[-/]\d{1,3})?|[0-9a-f]|_[a-z-]{1,15}|[a-z]{1,2})$")

_DIGEST = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})")

# Uluslararası adlar DNS'te punycode (xn--) ile, yani yine bu karakterlerle taşınır.
_REGISTRABLE_NAME = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def shannon_entropy(text: str) -> float:
    """Verilen metnin Shannon entropisini hesaplar."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = defaultdict(int)
    for char in text:
        counts[char] += 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def compute_base_domain(query_name: str) -> str:
    """Bir DNS sorgu adından, gruplama için kullanılacak "temel alan adı"nı çıkarır.

    Naif yaklaşım sondan iki etiketi alır (`"sub.evil.com"` -> `"evil.com"`),
    ancak çok parçalı public suffix'lere sahip alan adlarında
    (`"sub.firma.com.tr"`, `"sub.firma.co.uk"`) bu, suffix'in kendisini
    ("com.tr", "co.uk") temel alan adı sanar; bunun sonucunda birbiriyle
    hiçbir ilgisi olmayan şirketlerin ".com.tr"/".co.uk" trafiği aynı
    (src_ip, base_domain) kovasında toplanır — hem yanlış-pozitif
    SEC-DNS-TUNNEL-001 bulgularına hem de bulgudaki `base_domain` kanıt
    alanının anlamsız bir suffix'e (ör. gerçek saldırgan alan adı yerine
    "com.tr") işaret etmesine yol açar.

    `config.DNS_TUNNEL_MULTI_LABEL_SUFFIXES` tam bir Public Suffix List
    (PSL) değildir — offline çalışma gereksinimi nedeniyle internetten
    PSL çekmek yerine en yaygın çok parçalı suffix'leri kapsayan küçük,
    statik bir tablo kullanılır. Tabloda olmayan bir suffix ile
    karşılaşılırsa eski (sondan-iki-etiket) davranışa sessizce geri döner.
    """
    parts = query_name.split(".")
    if len(parts) < 2:
        return query_name

    last_two = ".".join(parts[-2:])
    if len(parts) >= 3 and last_two in config.DNS_TUNNEL_MULTI_LABEL_SUFFIXES:
        return ".".join(parts[-3:])
    return last_two


def has_public_suffix_shape(name: str) -> bool:
    """Adın son etiketi bir üst düzey alan adı olabilir mi (rakamsız, kısa ya da punycode)?"""
    suffix = name.rstrip(".").rpartition(".")[2]
    return suffix.startswith("xn--") or (len(suffix) <= 24 and not any(c.isdigit() for c in suffix))


def carries_encoded_data(subdomain: str) -> bool:
    """Alt alan adında kodlanmış veri olabilecek kesintisiz uzun ya da rastgele bir parça var mı?"""
    return any(
        len(chunk) >= config.DNS_TUNNEL_MIN_CHUNK_LENGTH
        for chunk in re.split(r"[.-]", subdomain)
    ) or any(looks_generated(label) for label in subdomain.split("."))


def is_digest_lookup(subdomain: str) -> bool:
    """Tek bir dosya özeti (MD5, SHA-1, SHA-256) taşıyan ad mı? Antivirüsler böyle sorar."""
    chunks = [label for label in subdomain.split(".") if len(label) >= config.DNS_TUNNEL_MIN_CHUNK_LENGTH]
    return len(chunks) == 1 and _DIGEST.fullmatch(chunks[0]) is not None


def is_infrastructure_name(name: str) -> bool:
    """Ad, ağın kendi işleyişine ait mi (mDNS `.local` ya da geçerli bir ters DNS adı)?

    Bu adlar doğaları gereği uzun ve çok sayıdadır: bir ip6.arpa adı 72
    karakterdir, bir log sunucusu saniyede onlarca PTR sorar. `.local`
    yerel ağdan çıkmadığı için dışarı veri taşıyamaz.
    """
    labels = name.lower().rstrip(".").split(".")
    if labels[-1] == "local":
        return True
    if labels[-2:] in (["in-addr", "arpa"], ["ip6", "arpa"]):
        return all(_REVERSE_LABEL.match(label) for label in labels[:-2])
    return False


def dns_client(packet: PacketInfo) -> str | None:
    """Sorguyu yapan istemci: yanıt paketinde kaynak değil HEDEF adrestir."""
    return packet.dst_ip if packet.dns_is_response else packet.src_ip


def is_registrable_name(name: str) -> bool:
    """Ad, bir kayıt kuruluşundan alınabilecek biçimde mi (harf, rakam, tire)?

    53. porttan DNS olmayan veri geçtiğinde ikili çöp alan adı gibi okunur.
    Gerçek bir DNS kaydında 149 böyle "ad" yüzünden HIGH önemde DGA bulgusu
    çıkıyordu. Noktasız adlar (yerel bilgisayar adı: "grsm-57f376241d") da elenir.
    Zararlı yazılım yalnızca kaydedilebilir adları kullanabilir.
    """
    return _REGISTRABLE_NAME.fullmatch(name) is not None


def looks_generated(label: str) -> bool:
    """Etiket, bir algoritma tarafından üretilmiş gibi mi görünüyor?

    Entropi TEK BAŞINA yetmez: kısa metinde yalnızca "harfler tekrar
    etmiyor" demektir ve "stackoverflow" (3,55) DGA sayılıyordu. Ek olarak
    doğal dilde görülmeyen bir yapı aranır. Ölçüm (20.000 birleşik kelime):
    yanlış pozitif %13,9'dan %0,9'a indi; 16 karakterlik rastgele adlarda
    yakalama harf+rakam için %97, onaltılık için %85, yalnız harf için %48
    (yalnız entropiyle bu da en fazla %54'tü).
    """
    if len(label) < config.DGA_MIN_LABEL_LENGTH or label.startswith("xn--"):
        return False  # Punycode kodlaması her zaman rastgele görünür

    entropy = shannon_entropy(label)
    pairs = list(pairwise(label))
    digit_switches = sum(
        a.isalnum() and b.isalnum() and a.isdigit() != b.isdigit() for a, b in pairs
    )
    # Onaltılık alfabe yalnızca 16 simgelidir; entropisi harflerinkinden düşük kalır.
    if digit_switches >= config.DGA_MIN_DIGIT_SWITCHES and entropy >= config.DGA_MIXED_ENTROPY_THRESHOLD:
        return True
    if entropy < config.DGA_ENTROPY_THRESHOLD:
        return False

    letters = [c for c in label if c.isalpha()]
    vowel_ratio = sum(c in _VOWELS for c in letters) / len(letters) if letters else 0.0
    longest_consonants = max(len(run) for run in re.split(r"[aeiouy\W\d_]", label))
    rare_pairs = sum(
        a.isalpha() and b.isalpha() and not {a, b} & _VOWELS and bool({a, b} & _RARE_CONSONANTS)
        for a, b in pairs
    )
    return (
        vowel_ratio < config.DGA_MAX_VOWEL_RATIO
        or longest_consonants >= config.DGA_MIN_CONSONANT_RUN
        or rare_pairs >= config.DGA_MIN_RARE_PAIRS
    )


def collect_unique_query_domains(packets: list[PacketInfo]) -> dict[str, list[PacketInfo]]:
    """Sorgulanan domain adlarına göre paketleri gruplar."""
    domains_map: dict[str, list[PacketInfo]] = defaultdict(list)
    for pkt in packets:
        # DNS büyük/küçük harfe duyarsızdır ve bazı çözümleyiciler harfleri
        # bilerek karıştırır (0x20 kodlaması). İndirgenmezse aynı ad onlarca
        # ayrı alan adı sayılır, karışık harfler entropiyi de şişirir.
        if pkt.dns_query_name and not is_infrastructure_name(pkt.dns_query_name):
            domains_map[pkt.dns_query_name.lower()].append(pkt)
    return domains_map


def earliest_packet(packets: list[PacketInfo]) -> PacketInfo:
    """Listedeki en erken paketi döndürür; BOZUK zaman damgalarını atlar.

    Parser, okunamayan bir zaman damgasını `epoch_time=0.0` sentinel'i ile
    işaretleyip paketi listede tutar (bkz. parser._parse_single_packet).
    Düz bir `min(..., key=epoch_time)` bu sentinel'i her zaman "en erken"
    seçer; sonuçta bulgunun `timestamp` alanı ve kanıttaki "İlk Görülme"
    değeri raporda 1970-01-01 olarak görünür — capture'ın gerçek zamanıyla
    hiç ilgisi olmayan bir tarih. statistics.py aynı sentinel'i zaman bazlı
    hesaplardan zaten dışlıyor; bu yardımcı, aynı korumayı DNS tabanlı
    kurallara (long-domain, DGA) taşır.

    Hiç geçerli zamanlı paket yoksa elde olan en iyi veriye düşülür:
    bulgu üretilmemesindense 0.0 zamanlı bulgu üretmek yeğdir (kanıt kaybı
    olmaz, kural sessizce kaybolmaz).
    """
    valid = [p for p in packets if p.epoch_time > 0]
    return min(valid or packets, key=lambda p: p.epoch_time)


def first_valid_time(records: Iterable[dict[str, Any]]) -> float:
    """Kanıt kayıtlarındaki en erken zaman; bozuk (0.0) damgaları atlar (bkz. `earliest_packet`)."""
    times = [float(record["timestamp"]) for record in records]
    return min([t for t in times if t > 0] or times)
