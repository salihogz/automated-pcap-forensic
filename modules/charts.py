# modules/charts.py
"""
Automated PCAP Forensic Analysis Tool - Rapor grafikleri.

İstatistikleri base64 PNG grafiklere ve yanlarındaki analist tablolarına
çevirir. HTML raporu ile PDF aynı grafik listesini (`build_chart_sections`)
kullanır. Grafikler harici dosyaya referans vermez; rapor internet bağlantısı
olmayan bir inceleme istasyonunda da tek dosya olarak açılabilmelidir.
"""
import base64
import io
import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

import matplotlib

matplotlib.use("Agg")  # GUI'siz ortamlarda (sunucu/CI) render için zorunlu.

import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter, NullFormatter

import config
from modules.models import GeneralStatistics
from modules.presentation import format_bytes

# GÜVENLİK: matplotlib, etiket metinlerindeki "$...$" çiftlerini varsayılan
# olarak TeX matematik ifadesi (mathtext) sayıp ayrıştırır. Grafik etiketleri
# capture'dan gelen -- yani SALDIRGANIN KONTROLÜNDEKİ -- hostname'leri içerir
# (bkz. ip_hostname_map; DNS yanıtlarından türetilir). Ayrıştırılamayan bir
# ifade ValueError fırlatır ve bu istisna ChartBuilder ile main() arasında
# hiçbir yerde yakalanmaz: RAPOR HİÇ ÜRETİLEMEZ.
#
# Yani hedef ağda "a$$b.example.com" gibi bir alan adının çözümlenmesini
# sağlayabilen bir saldırgan, kendi trafiğinin adli raporunun hiç
# oluşturulmamasını sağlayabiliyordu -- delili yok etmeye yakın bir etki.
# Doğrulanan payload'lar: "a$$b.com", "a$\frac{1}$b.com", "a$\nonexistentcmd$b.com".
#
# `text.parse_math=False` mathtext ayrıştırmasını tümüyle kapatır; "$" düz bir
# karakter olarak basılır. Etiketleri tek tek kaçırmak yerine bunun seçilmesi
# bilinçlidir: sonradan eklenen her grafik de kendiliğinden korunur.
#
# `matplotlib.use()`'un aksine bu ayarın import'lardan ÖNCE olması gerekmez --
# rcParams render anında okunur -- bu yüzden import bloğunun altında duruyor
# (E402: import'lar dosyanın başında kalsın).
matplotlib.rcParams["text.parse_math"] = False


@dataclass(frozen=True, slots=True)
class TableRow:
    """Grafik yanındaki analist veri tablosunun bir satırı."""

    label: str
    value: str


@dataclass(frozen=True, slots=True)
class ChartSection:
    """Rapor içerisindeki grafik ve tablo bölümünü temsil eden tip güvenli yapı."""

    id: str
    title: str
    description: str
    image: str
    table: list[TableRow]
    val_header: str


def _time_label(epoch: float, time_format: str) -> str:
    """Zaman çizelgesi etiketi. Takvime sığmayan değer ham yazılır.

    Bozuk zaman damgalı (yıl 53827) tek bir paket, HTML ve PDF raporunun tamamını düşürüyordu.
    """
    try:
        return datetime.fromtimestamp(epoch, tz=UTC).strftime(time_format)
    except (ValueError, OverflowError, OSError):
        return f"{epoch:.15g}"


class ChartBuilder:
    """İstatistik verilerinden base64 kodlu PNG grafikler ve detay tabloları inşa eder.

    Bu sınıf bilinçli olarak Jinja2'den, dosya sisteminden ve Reporter'ın
    geri kalanından habersizdir (sadece dict/list -> (str, list[TableRow])
    dönüşümü yapar). Bu izolasyon, matplotlib çağrılarını mock'lamadan gerçek
    girdi/çıktı üzerinden birim test etmeyi mümkün kılabilir.
    """

    _FIGSIZE: Final[tuple[float, float]] = (8.0, 4.2)
    _DPI: Final[int] = 110

    # Bu orandan (en büyük / en küçük protokol) itibaren x ekseni logaritmik
    # ölçeğe geçer. Bkz. protocol_distribution_chart.
    _LOG_SCALE_RATIO_THRESHOLD: Final[float] = 100.0

    def protocol_distribution_chart(
        self, distribution: dict[str, int]
    ) -> tuple[str | None, list[TableRow]]:
        """Protokol dağılımı için yatay bar grafiği ve analist veri tablosu üretir.

        NEDEN PASTA DEĞİL: Gerçek trafikte protokol dağılımı neredeyse her
        zaman tek bir protokolün ezici üstünlüğüyle gelir. Ölçülen bir
        capture'da 233.136 TLS paketine karşılık 328 DNS ve 26 NTP paketi
        vardı; yani oran 9000:1. Pasta grafiğinde bu, %98,4'lük tek bir
        daire ve gözle görülemeyen -bir çizgiden ince- dilimler demekti;
        legend "NTP (%0.0)" yazıyordu. Oysa adli analizde ilginç olan
        genellikle ezici çoğunluk DEĞİL, tam da o uzun kuyruktur: 26 paketlik
        beklenmedik bir protokol, 233 bin paketlik sıradan HTTPS trafiğinden
        çok daha anlamlıdır.

        Yatay bar + gerektiğinde LOGARİTMİK x ekseni bu kuyruğu görünür kılar.
        Ölçek koşulludur: en büyük/en küçük oranı
        `_LOG_SCALE_RATIO_THRESHOLD`'un altındaysa doğrusal ölçek daha dürüst
        ve okunaklıdır. Hangi ölçeğin kullanıldığı eksen etiketine yazılır ki
        logaritmik bir grafik yanlışlıkla doğrusal okunmasın; ayrıca her
        barın ucuna GERÇEK sayı ve yüzde yazılır, dolayısıyla görsel oran
        yanıltsa bile veri tam olarak okunabilir.
        """
        if not distribution:
            return None, []

        items = sorted(distribution.items(), key=lambda kv: kv[1], reverse=True)
        total = sum(value for _, value in items)

        # barh en büyüğü en üstte göstersin diye ters çeviriyoruz.
        labels = [label for label, _ in reversed(items)]
        values = [value for _, value in reversed(items)]

        smallest = min(v for v in values if v > 0) if any(values) else 1
        use_log = max(values) / smallest >= self._LOG_SCALE_RATIO_THRESHOLD

        fig, ax = plt.subplots(figsize=self._FIGSIZE, dpi=self._DPI)
        bars = ax.barh(labels, values, color="#2563eb")
        ax.set_title("Protokol Dağılımı")

        if use_log:
            self._apply_log_scale(ax)
            # Log ekseninde bar tabanı 0 olamaz; sol sınır 1 paketin biraz
            # altına çekilir ki en küçük protokolün barı da görünür kalsın.
            ax.set_xlim(left=0.7, right=max(values) * 3)
            ax.set_xlabel("Paket Sayısı (logaritmik ölçek)")
        else:
            ax.set_xlim(right=max(values) * 1.25)
            ax.set_xlabel("Paket Sayısı")

        for bar, value in zip(bars, values, strict=True):
            ax.annotate(
                f"{value:,} ({value / total:.1%})",
                xy=(bar.get_width(), bar.get_y() + bar.get_height() / 2),
                xytext=(4, 0),
                textcoords="offset points",
                va="center",
                fontsize=8,
            )

        fig.tight_layout()

        table_data = [
            TableRow(label=label, value=f"{value:,} ({value / total:.1%})")
            for label, value in items
        ]
        return self._to_base64(fig), table_data

    # Katman bazlı grafikte her katmanın rengi. Sıra aynı zamanda grafikteki
    # yukarıdan aşağıya sırayı belirler (ağ -> taşıma -> uygulama, yani
    # paketin katman yığınındaki sırayla).
    _PROTOCOL_LAYERS: Final[tuple[tuple[str, str], ...]] = (
        ("Ağ", "#0ea5e9"),
        ("Taşıma", "#2563eb"),
        ("Uygulama", "#7c3aed"),
    )

    # İstatistik motoru, ilgili katmanı olmayan paketleri "UNKNOWN" anahtarı
    # altında sayar (ör. bir ICMP paketinin uygulama katmanı yoktur). Ham
    # anahtar raporda anlamsız durduğu için sunumda çevrilir; bilgi ATILMAZ,
    # çünkü "kaç paketin uygulama protokolü belirlenemedi" başlı başına bir
    # bulgudur (tanınmayan/özel protokoller orada saklanır).
    _UNKNOWN_DISPLAY: Final[str] = "Belirlenemedi"

    def layered_protocol_chart(
        self,
        network: dict[str, int],
        transport: dict[str, int],
        application: dict[str, int],
    ) -> tuple[str | None, list[TableRow]]:
        """Ağ / taşıma / uygulama katmanlarının her birini ayrı ayrı gösterir.

        Neden `protocol_distribution_chart`'a ek olarak gerekli: o grafik her
        paketi TEK BİR kez, tespit edilebilen EN ÜST katmanın adıyla sayar.
        Bu, "hangi uygulama trafiği var" sorusunu yanıtlar ama katmanları
        birbirinin üstüne katlar: 233.136 TLS paketinin aynı zamanda 233.136
        TCP paketi olduğu görünmez, çünkü o paketler TCP olarak hiç sayılmaz.
        Analistin sorduğu "bu capture'da taşıma katmanında ne var" ya da
        "kaç paketin uygulama protokolü belirlenemedi" soruları o grafikten
        cevaplanamaz.

        Üç dağılımın her biri toplam paket sayısına eşittir (eksik katmanlar
        "UNKNOWN" altında sayılır), dolayısıyla katmanlar birbiriyle
        karşılaştırılabilir.

        Ölçek ve etiketleme `protocol_distribution_chart` ile aynı kuralları
        izler (koşullu logaritmik eksen, bar ucunda gerçek sayı + yüzde), ki
        iki grafik yan yana dururken aynı dilde konuşsunlar.
        """
        layers = (network, transport, application)
        if not any(layers):
            return None, []

        # barh 0. indeksi en alta koyar; ağ katmanı en üstte görünsün diye
        # katmanlar ters sırada gezilir.
        bar_labels: list[str] = []
        bar_values: list[int] = []
        bar_colors: list[str] = []
        table_data: list[TableRow] = []

        for (layer_name, color), distribution in zip(
            self._PROTOCOL_LAYERS, layers, strict=True
        ):
            if not distribution:
                continue
            layer_total = sum(distribution.values())
            items = sorted(distribution.items(), key=lambda kv: kv[1], reverse=True)
            for protocol, count in items:
                display = self._UNKNOWN_DISPLAY if protocol == "UNKNOWN" else protocol
                bar_labels.append(f"{layer_name} · {display}")
                bar_values.append(count)
                bar_colors.append(color)
                share = count / layer_total if layer_total else 0.0
                table_data.append(
                    TableRow(label=f"{layer_name} · {display}", value=f"{count:,} ({share:.1%})")
                )

        if not bar_values:
            return None, []

        # Yükseklik bar sayısına göre büyür: sabit yükseklikte 10+ bar
        # birbirine yapışıp okunmaz hale geliyordu.
        height = max(self._FIGSIZE[1], 0.34 * len(bar_values) + 1.4)
        fig, ax = plt.subplots(figsize=(self._FIGSIZE[0], height), dpi=self._DPI)

        positions = range(len(bar_values))
        bars = ax.barh(
            list(positions),
            list(reversed(bar_values)),
            color=list(reversed(bar_colors)),
        )
        ax.set_yticks(list(positions))
        ax.set_yticklabels(list(reversed(bar_labels)))
        ax.set_title("Katman Bazlı Protokol Dağılımı")

        drawn_values = list(reversed(bar_values))
        smallest = min(v for v in drawn_values if v > 0)
        if max(drawn_values) / smallest >= self._LOG_SCALE_RATIO_THRESHOLD:
            self._apply_log_scale(ax)
            ax.set_xlim(left=0.7, right=max(drawn_values) * 3)
            ax.set_xlabel("Paket Sayısı (logaritmik ölçek)")
        else:
            ax.set_xlim(right=max(drawn_values) * 1.25)
            ax.set_xlabel("Paket Sayısı")

        for bar, value in zip(bars, drawn_values, strict=True):
            ax.annotate(
                f"{value:,}",
                xy=(bar.get_width(), bar.get_y() + bar.get_height() / 2),
                xytext=(4, 0),
                textcoords="offset points",
                va="center",
                fontsize=8,
            )

        handles = [
            plt.Rectangle((0, 0), 1, 1, color=color)
            for (name, color), distribution in zip(self._PROTOCOL_LAYERS, layers, strict=True)
            if distribution
        ]
        names = [
            name
            for (name, _color), distribution in zip(self._PROTOCOL_LAYERS, layers, strict=True)
            if distribution
        ]
        # loc="best": barlar katman içinde azalan sırada olduğu için boş alan
        # genellikle sağ altta kalır, ama tek satırlık bir katman varsa orası
        # dolu olabilir. Sabit bir köşe seçmek yerine matplotlib'in çakışmayı
        # en aza indiren yerleşimi kullanılıyor.
        ax.legend(handles, names, title="Katman", loc="best", fontsize=8, frameon=False)

        fig.tight_layout()
        return self._to_base64(fig), table_data

    # Grafik çubuğu etiketlerinde hostname bu uzunluktan sonra kesilir;
    # aksi halde uzun bir domain adı (örn. bir CDN'in tam alt alan adı)
    # sol eksen genişliğini anlamsız şekilde büyütüp grafiği okunaksız
    # hale getirebilir. Tam (kesilmemiş) hostname her zaman yan tablodadır.
    _CHART_HOSTNAME_MAX_LEN: Final[int] = 28

    def top_hosts_chart(
        self,
        hosts: Sequence[tuple[str, int]],
        title: str,
        xlabel: str,
        value_formatter: Callable[[int], str] | None = None,
        hostname_map: dict[str, str] | None = None,
    ) -> tuple[str | None, list[TableRow]]:
        """Top-K host listesi (talker/bandwidth) için yatay bar grafiği ve tablo üretir.

        `hostname_map` verilirse (IP -> DNS içinde görülen hostname), her
        host etiketi "IP (hostname)" biçiminde zenginleştirilir. Bu, bir
        analistin sadece IP'ye bakarak trafiğin nereden geldiğini tahmin
        etmek zorunda kalmadan doğrudan görmesini sağlar. Eşleşmesi olmayan
        (DNS'te hiç görülmemiş) IP'ler değişmeden, sade IP olarak kalır.
        """
        if not hosts:
            return None, []

        top = list(hosts[: config.TOP_N_TALKERS])

        def _display_label(host: str, *, for_chart: bool) -> str:
            hostname = (hostname_map or {}).get(host)
            if not hostname:
                return host
            if for_chart and len(hostname) > self._CHART_HOSTNAME_MAX_LEN:
                hostname = hostname[: self._CHART_HOSTNAME_MAX_LEN - 1] + "…"
            return f"{host} ({hostname})"

        # barh en üstte en büyük değeri göstersin diye ters çeviriyoruz.
        labels = [_display_label(host, for_chart=True) for host, _ in reversed(top)]
        values = [count for _, count in reversed(top)]

        fig, ax = plt.subplots(figsize=self._FIGSIZE, dpi=self._DPI)
        ax.barh(labels, values, color="#2563eb")
        ax.set_title(title)
        ax.set_xlabel(xlabel)
        if value_formatter:
            # Biçimlenmezse büyük baytlar "1e7" çarpanıyla yazılır.
            ax.xaxis.set_major_formatter(lambda value, _position: value_formatter(value))
        fig.tight_layout()

        fmt = value_formatter or (lambda v: f"{v:,}")
        table_data = [
            TableRow(label=_display_label(host, for_chart=False), value=fmt(count))
            for host, count in top
        ]
        return self._to_base64(fig), table_data

    def port_distribution_chart(
        self,
        ports: dict[int, int],
        title: str | None = None,
        color: str = "#059669",
    ) -> tuple[str | None, list[TableRow]]:
        """En sık görülen ilk N port için dikey bar grafiği ve tablo üretir.

        `title`/`color` parametreleri, aynı grafiğin TCP ve UDP port dağılımı
        için ayrı ayrı (ve görsel olarak birbirinden ayırt edilebilir şekilde)
        üretilebilmesi içindir; verilmezse başlık ve renk varsayılana düşer.
        """
        if not ports:
            return None, []

        top = sorted(ports.items(), key=lambda kv: kv[1], reverse=True)[: config.TOP_N_PORTS]
        labels = [str(port) for port, _ in top]
        values = [count for _, count in top]

        fig, ax = plt.subplots(figsize=self._FIGSIZE, dpi=self._DPI)
        ax.bar(labels, values, color=color)
        ax.set_title(title or f"Port Dağılımı (İlk {config.TOP_N_PORTS})")
        ax.set_xlabel("Port")
        ax.set_ylabel("Paket Sayısı")
        ax.tick_params(axis="x", rotation=45)
        fig.tight_layout()

        table_data = [
            TableRow(label=f"Port {port}", value=f"{count:,}") for port, count in top
        ]
        return self._to_base64(fig), table_data

    def timeline_chart(
        self, timeline: dict[float, int]
    ) -> tuple[str | None, list[TableRow]]:
        """Zaman kovalarına (bucket) göre paket trafiği çizgi grafiği ve tablo üretir."""
        if not timeline:
            return None, []

        items = sorted(timeline.items())
        # Bir günü aşan capture'da yalnızca saat yazmak iki farklı günü aynı gösterir.
        multi_day = items[-1][0] - items[0][0] >= 86400
        time_format = "%d.%m %H:%M:%S" if multi_day else "%H:%M:%S"
        formatted_labels = [_time_label(ts, time_format) for ts, _ in items]
        bin_width, bins = self._resample_timeline(items)
        values = [count for _, count in bins]
        bin_labels = [_time_label(ts, time_format) for ts, _ in bins]

        fig, ax = plt.subplots(figsize=self._FIGSIZE, dpi=self._DPI)
        ax.plot(range(len(values)), values, color="#dc2626", linewidth=1.5)
        ax.fill_between(range(len(values)), values, alpha=0.15, color="#dc2626")
        ax.set_title("Zaman Çizelgesi (Paket Trafiği)")
        ax.set_ylabel(f"Paket Sayısı / {bin_width:g} sn")
        ax.set_xlabel("Zaman (UTC)")

        step = max(len(bin_labels) // 10, 1)
        tick_positions = range(0, len(bin_labels), step)
        ax.set_xticks(list(tick_positions))
        ax.set_xticklabels([bin_labels[i] for i in tick_positions], rotation=45, ha="right")
        fig.tight_layout()

        table_data = self._build_timeline_table(items, formatted_labels)
        return self._to_base64(fig), table_data

    @staticmethod
    def _apply_log_scale(ax: plt.Axes) -> None:
        """X eksenini logaritmik yapar ve işaretleri düz sayı olarak yazar.

        Varsayılan log biçimlendirici etiketleri mathtext ile üretir; mathtext
        güvenlik gerekçesiyle kapalı olduğundan (bkz. `text.parse_math`)
        eksende "100" yerine ham "$\\mathdefault{10^{2}}$" yazıyordu.
        """
        ax.set_xscale("log")
        ax.xaxis.set_major_formatter(FuncFormatter(lambda value, _pos: f"{value:,.0f}"))
        ax.xaxis.set_minor_formatter(NullFormatter())

    @staticmethod
    def _resample_timeline(items: list[tuple[float, int]]) -> tuple[float, list[tuple[float, int]]]:
        """Zaman çizelgesini EŞİT aralıklı, boşlukları sıfırla dolu dilimlere çevirir.

        İstatistikler yalnızca paket görülen saniyeleri tutar. Bunlar olduğu gibi
        yan yana çizildiğinde 10 saatlik bir sessizlik grafikte hiç görünmüyor,
        iki ayrı saldırı dalgası tek ve kesintisiz bir olay gibi duruyordu.
        Dilim sayısı sınırlıdır; bozuk tek bir zaman damgası milyonlarca boş
        dilim üretemez.
        """
        start = items[0][0]
        base = config.TIMELINE_BUCKET_SECONDS
        slots = int((items[-1][0] - start) // base) + 1
        width = base * math.ceil(slots / config.TIMELINE_CHART_MAX_POINTS)
        counts = [0] * (int((items[-1][0] - start) // width) + 1)
        for ts, count in items:
            counts[int((ts - start) // width)] += count
        return width, [(start + i * width, count) for i, count in enumerate(counts)]

    @staticmethod
    def _build_timeline_table(
        items: list[tuple[float, int]], formatted_labels: list[str]
    ) -> list[TableRow]:
        """Zaman çizelgesi analist tablosunu üretir.

        Bucket sayısı `config.TIMELINE_TABLE_MAX_ROWS` altındaysa birebir
        (saniye/bucket başına bir satır) gösterilir. Üzerindeyse -uzun
        capture'larda tablonun yüzlerce satıra çıkıp raporu kullanılamaz hale
        getirmemesi için- ardışık bucket'lar otomatik olarak daha geniş zaman
        dilimlerinde toplanır (sum). Grafiğin dilimlemesi bundan bağımsızdır
        (bkz. `_resample_timeline`).
        """
        max_rows = config.TIMELINE_TABLE_MAX_ROWS
        total_buckets = len(items)

        if total_buckets <= max_rows:
            return [
                TableRow(label=label, value=f"{count:,}")
                for label, (_, count) in zip(formatted_labels, items, strict=True)
            ]

        chunk_size = math.ceil(total_buckets / max_rows)
        table_data: list[TableRow] = []
        for start in range(0, total_buckets, chunk_size):
            end = min(start + chunk_size, total_buckets)
            chunk_total = sum(count for _, count in items[start:end])
            start_label = formatted_labels[start]
            end_label = formatted_labels[end - 1]
            label = start_label if start_label == end_label else f"{start_label} – {end_label}"
            table_data.append(TableRow(label=label, value=f"{chunk_total:,}"))

        return table_data

    @staticmethod
    def _to_base64(fig: plt.Figure) -> str:
        """Figure'ı PNG'ye render edip base64 string'e çevirir.

        `finally` bloğu ile figure ve buffer her koşulda kapatılır; aksi
        halde matplotlib figure nesneleri process ömrü boyunca bellekte
        birikir (rapor çok sayıda grafik ürettiğinde ciddi bir memory
        leak kaynağıdır).
        """
        buffer = io.BytesIO()
        try:
            fig.savefig(buffer, format="png", bbox_inches="tight")
            return base64.b64encode(buffer.getvalue()).decode("ascii")
        finally:
            plt.close(fig)
            buffer.close()


def build_chart_sections(
    statistics: GeneralStatistics, chart_builder: ChartBuilder
) -> list[ChartSection]:
    """Tüm grafikleri ve bunlara ait analist detay tablolarını tek bir listede toplar.

    Reporter'ın bir metodu değil, modül seviyesinde bir fonksiyondur: HTML
    raporu (Reporter) ve PDF export'u (modules/exporters/pdf_exporter.py) AYNI
    grafik kümesini, aynı başlık ve açıklamalarla göstermek zorundadır. Aynı
    capture'ın iki adli çıktısının farklı grafikler içermesi, hangisinin
    eksik olduğu sorusunu doğurur; tek liste tanımı bu soruyu ortadan kaldırır.
    PDF'in bunun için bir Reporter (ve dolayısıyla bir Jinja2 ortamı)
    kurmasına da gerek kalmaz.
    """
    charts: list[ChartSection] = []

    img, table = chart_builder.protocol_distribution_chart(
        statistics.protocol_distribution
    )
    if img:
        charts.append(
            ChartSection(
                id="protocol_distribution",
                title="Protokol Dağılımı",
                description=(
                    "Yakalanan her paket, tespit edilebilen en üst katmanın protokolüyle "
                    "tam olarak bir kez sayılır (uygulama → taşıma → ağ katmanı). Tek bir "
                    "protokolün baskın olduğu capture'larda küçük protokollerin de "
                    "görünebilmesi için ölçek logaritmik olabilir; bar uçlarındaki "
                    "sayılar her zaman gerçek paket sayısıdır."
                ),
                image=img,
                table=table,
                val_header="Paket Sayısı",
            )
        )

    # Protokol grafiğinin hemen ardında: o grafik her paketi yalnızca en
    # üst katmanıyla sayar, bu grafik ise üç katmanın her birini ayrı ayrı
    # gösterir (bkz. ChartBuilder.layered_protocol_chart).
    img, table = chart_builder.layered_protocol_chart(
        statistics.network_protocol_distribution,
        statistics.transport_protocol_distribution,
        statistics.application_protocol_distribution,
    )
    if img:
        charts.append(
            ChartSection(
                id="layered_protocol_distribution",
                title="Katman Bazlı Protokol Dağılımı",
                description=(
                    "Ağ, taşıma ve uygulama katmanlarının her biri ayrı ayrı. Bir üstteki "
                    "grafik her paketi yalnızca en üst katmanıyla saydığı için, örneğin "
                    "TLS paketlerinin aynı zamanda TCP paketi olduğu orada görünmez. "
                    "Uygulama katmanındaki \"Belirlenemedi\" satırı, protokolü tespit "
                    "edilemeyen paketleri gösterir."
                ),
                image=img,
                table=table,
                val_header="Paket Sayısı",
            )
        )

    img, table = chart_builder.top_hosts_chart(
        statistics.top_source_ips,
        "En Aktif Hostlar (Top Talkers)",
        "Paket Sayısı",
        hostname_map=statistics.ip_hostname_map,
    )
    if img:
        charts.append(
            ChartSection(
                id="top_talkers",
                title="En Aktif Hostlar (Top Talkers)",
                description="Ağ üzerinde en yüksek miktarda paket üreten/gönderen kaynak IP adresleri.",
                image=img,
                table=table,
                val_header="Paket Sayısı",
            )
        )

    img, table = chart_builder.top_hosts_chart(
        statistics.top_bandwidth_hosts,
        "En Yüksek Bant Genişliği Kullananlar",
        "Boyut",
        value_formatter=format_bytes,
        hostname_map=statistics.ip_hostname_map,
    )
    if img:
        charts.append(
            ChartSection(
                id="top_bandwidth_hosts",
                title="En Yüksek Bant Genişliği Kullananlar",
                description="Toplam veri aktarım hacmi açısından ağ bant genişliğini en çok tüketen hostlar.",
                image=img,
                table=table,
                val_header="Toplam Boyut",
            )
        )

    img, table = chart_builder.port_distribution_chart(
        dict(statistics.top_tcp_ports),
        title=f"TCP Port Dağılımı (İlk {config.TOP_N_PORTS})",
    )
    if img:
        charts.append(
            ChartSection(
                id="port_distribution",
                title="TCP Port Dağılımı",
                description="Trafikte en sık hedef alınan ve kullanılan ilk TCP portlarının paket yoğunluğu.",
                image=img,
                table=table,
                val_header="Paket Sayısı",
            )
        )

    # `top_udp_ports` istatistik motorunda hesaplanıyordu ama rapora hiç
    # girmiyordu: DNS, DHCP, NTP ve günümüzde web trafiğinin büyük
    # bölümünü taşıyan QUIC/HTTP3 UDP üzerinde koşar, dolayısıyla yalnızca
    # TCP portlarını göstermek capture'ın önemli bir kısmını görünmez
    # bırakıyordu.
    img, table = chart_builder.port_distribution_chart(
        dict(statistics.top_udp_ports),
        title=f"UDP Port Dağılımı (İlk {config.TOP_N_PORTS})",
        color="#7c3aed",
    )
    if img:
        charts.append(
            ChartSection(
                id="udp_port_distribution",
                title="UDP Port Dağılımı",
                description=(
                    "UDP üzerinde en sık görülen portlar (DNS, DHCP, NTP, QUIC/HTTP3 vb.) "
                    "ve paket yoğunlukları."
                ),
                image=img,
                table=table,
                val_header="Paket Sayısı",
            )
        )

    img, table = chart_builder.timeline_chart(statistics.timeline)
    if img:
        charts.append(
            ChartSection(
                id="timeline",
                title="Zaman Çizelgesi (Paket Trafiği)",
                description=(
                    "Analiz edilen zaman aralığı boyunca ağ trafiğinde meydana gelen "
                    "anlık yoğunlaşma ve dalgalanmalar."
                ),
                image=img,
                table=table,
                val_header="Paket Sayısı",
            )
        )

    return charts
