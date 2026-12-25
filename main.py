"""
Automated PCAP Forensic Analysis Tool - CLI Entry Point
"""

import argparse
import io
import logging
import os
import signal
import sys
from collections.abc import Sequence
from contextlib import suppress
from functools import partial
from pathlib import Path
from typing import Any


def _stop_while_loading(_signal: int, _frame: Any) -> None:
    """Modüller yüklenirken gelen Ctrl+C. Henüz hiçbir çıktı açılmadığı için süreç hemen biter.

    Yükleme bir saniye kadar sürer ve `run`ın koruması ondan sonra başlar; ayrıca Scapy'nin bazı
    modülleri yükleme sırasındaki istisnayı yutabilir.
    """
    os.write(2, "\nAnaliz kullanıcı tarafından durduruldu.\n".encode())
    os._exit(130)


# `nohup` gibi Ctrl+C'yi kapatan bir ortamın seçimine dokunulmaz.
_IS_LOADING = __name__ == "__main__" and signal.getsignal(signal.SIGINT) is signal.default_int_handler
if _IS_LOADING:
    signal.signal(signal.SIGINT, _stop_while_loading)

from dotenv import load_dotenv

# Yol verilmezse üst klasörlerdeki yabancı bir `.env` de yüklenir ve IP adresleri habersizce dışarı sorulur.
load_dotenv(Path(__file__).resolve().parent / ".env")
import config
from modules.analysis import AnalysisResult, analyze
from modules.app_layer.evidence_masking import mask_evidence
from modules.app_layer.http import escape_text
from modules.exporters import EXPORTERS, ExportError, ExportPayload
from modules.output_paths import resolve_output_dir
from modules.reporter import Reporter, ReportGenerationError
from modules.settings_file import SettingsError, apply_settings, read_settings

logger = logging.getLogger(__name__)

# `--format` seçeneğinin kabul ettiği değerler. "html" listenin başındadır ve
# varsayılandır: araç bugüne kadar HTML raporu üretiyordu, bayrak verilmeyen
# çağrılar aynı şekilde davranmaya devam etmelidir (geriye uyumluluk).
HTML_FORMAT = "html"
ALL_FORMATS_KEYWORD = "all"
SUPPORTED_FORMATS: tuple[str, ...] = (HTML_FORMAT, *EXPORTERS)


class _SafeFormatter(logging.Formatter):
    """İletideki görünmeyen karakterleri kaçışlı yazar.

    Dosya adı, alan adı ya da hata metni dışarıdan gelir; içindeki uçbirim kodu ekrandaki
    kanıtı silebilir, satır sonu da sahte bir günlük satırı ekleyebilirdi.
    """

    def formatMessage(self, record: logging.LogRecord) -> str:  # noqa: N802 - logging'in kendi adı
        record.message = escape_text(record.message)
        return super().formatMessage(record)

    def formatException(self, ei: Any) -> str:  # noqa: N802
        return "\n".join(map(escape_text, super().formatException(ei).splitlines()))


def _ignore_write_errors(handler: logging.Handler, record: logging.LogRecord) -> None:
    """Kapanan boru ya da dolu disk her günlük satırında bir traceback bastırmasın."""
    if not isinstance(sys.exc_info()[1], OSError):
        logging.Handler.handleError(handler, record)


def setup_logging(verbose: bool = False) -> None:
    """Merkezi loglama yapılandırmasını başlatır."""
    log_level = logging.DEBUG if verbose else logging.INFO
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    log_error = None
    try:
        config.LOGS_DIR.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(
            config.LOGS_DIR / config.DEFAULT_LOG_NAME, encoding="utf-8", errors="backslashreplace",
        ))
    except OSError as error:
        log_error = error  # günlük yazılamıyor diye analiz durmaz
    for handler in handlers:
        handler.handleError = partial(_ignore_write_errors, handler)
        handler.setFormatter(_SafeFormatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logging.basicConfig(level=log_level, handlers=handlers, force=True)
    # Scapy'nin SSLv2 katmanındaki "Unknown cipher suite ..." gürültüsünü sustur.
    # Bu bir hata değil, pcap içindeki eski/rastgele cipher-suite ID'lerinden kaynaklanıyor.
    logging.getLogger("scapy").setLevel(logging.ERROR)
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    if log_error is not None:
        logger.warning("Günlük dosyası açılamadı, yalnız ekrana yazılıyor: %s", log_error)


def print_banner() -> None:
    banner = f"""
    ===============================================================
     Automated PCAP Forensic Analysis Tool (DFIR)
     Sürüm: {config.TOOL_VERSION} | Adli Bilişim Paket Analiz Aracı
    ===============================================================
    """
    print(banner)


def _positive_int(value: str) -> int:
    """argparse tipi: 1 ya da daha büyük tam sayı (sorguyu kapatmak için --no-intel var)."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("tam sayı olmalı") from None
    if number < 1:
        raise argparse.ArgumentTypeError("en az 1 olmalı; sorguyu kapatmak için --no-intel kullanın")
    return number


def parse_arguments() -> argparse.Namespace:
    arg_parser = argparse.ArgumentParser(description="PCAP/PCAPNG adli analiz aracı.")
    arg_parser.add_argument("-f", "--file", type=Path, help="Analiz edilecek PCAP dosya yolu")
    arg_parser.add_argument("-v", "--verbose", action="store_true", help="Debug seviyesinde loglama")
    arg_parser.add_argument(
        "--format",
        nargs="+",
        choices=[*SUPPORTED_FORMATS, ALL_FORMATS_KEYWORD],
        default=[HTML_FORMAT],
        metavar="BİÇİM",
        help=(
            "Üretilecek çıktı biçimleri (birden fazla verilebilir): "
            f"{', '.join(SUPPORTED_FORMATS)} veya '{ALL_FORMATS_KEYWORD}'. Varsayılan: {HTML_FORMAT}"
        ),
    )
    arg_parser.add_argument(
        "--no-intel",
        action="store_true",
        help=(
            "Threat Intelligence sorgularını kapatır: capture'daki hiçbir IP dış "
            "sağlayıcılara gönderilmez (gizli soruşturma / air-gapped kullanım)."
        ),
    )
    arg_parser.add_argument(
        "--intel-limit",
        type=_positive_int,
        default=None,
        metavar="N",
        help=(
            "Threat Intelligence için sorgulanacak azami IP sayısı; bulgularda geçen "
            f"ve en çok veri taşıyan IP'ler önce sorulur. Varsayılan: {config.THREAT_INTEL_MAX_IPS}"
        ),
    )
    arg_parser.add_argument(
        "--config",
        type=Path,
        metavar="DOSYA.toml",
        help="Tespit eşiklerini değiştiren TOML dosyası; değişen değerler raporda işaretlenir.",
    )
    return arg_parser.parse_args()


def resolve_export_formats(requested: Sequence[str]) -> list[str]:
    """`--format` değerlerini, tekrarları ayıklanmış kanonik sıraya çevirir.

    Sıra `SUPPORTED_FORMATS`'tan gelir, kullanıcının yazdığı sıradan değil:
    HTML raporunun önce üretilmesi, uzun süren PDF/CSV adımlarından biri
    beklenmedik bir şekilde başarısız olsa bile analistin elinde en kapsamlı
    çıktının bulunmasını sağlar.
    """
    if ALL_FORMATS_KEYWORD in requested:
        return list(SUPPORTED_FORMATS)
    return [fmt for fmt in SUPPORTED_FORMATS if fmt in set(requested)]


def run_exporters(payload: ExportPayload, formats: Sequence[str]) -> tuple[list[Path], list[str]]:
    """İstenen export biçimlerini çalıştırır; (yazılan dosyalar, başarısız biçimler) döndürür.

    Bir biçimin başarısız olması diğerlerini DURDURMAZ: PDF üretimi (ör.
    reportlab kurulu değilse) patladığında, aynı analizden üretilen JSON ve
    CSV çıktılarının da kaybedilmesi için hiçbir sebep yoktur. Başarısızlıklar
    yine de sessizce yutulmaz -- çağırana bildirilir ve çıkış kodunu etkiler.
    """
    output_dir = resolve_output_dir(payload.source_file)
    written: list[Path] = []
    failed: list[str] = []

    for format_name in formats:
        if format_name == HTML_FORMAT:
            continue  # HTML, Reporter tarafından ayrıca üretiliyor.
        try:
            written.extend(EXPORTERS[format_name]().export(payload, output_dir))
        except ExportError as exc:
            logger.error("%s export'u başarısız oldu: %s", format_name.upper(), exc)
            failed.append(format_name)

    return written, failed


def resolve_target_path(args: argparse.Namespace) -> Path | None:
    """Hedef pcap dosyasını -f parametresinden ya da samples/ dizininden (alt klasörler dahil) belirler."""
    if args.file:
        if not args.file.exists():
            logger.error("Belirtilen dosya bulunamadı: %s", args.file)
            return None
        return args.file

    # rglob kullanılıyor çünkü örnek dosyalar samples/clean/ ve
    # samples/malicious/ alt klasörlerinde tutuluyor.
    sample_files = sorted(
        f for ext in config.SUPPORTED_EXTENSIONS for f in config.SAMPLES_DIR.rglob(f"*{ext}")
    )
    if not sample_files:
        logger.error("Lütfen bir PCAP dosyası belirtin!")
        return None

    target_path = sample_files[0]
    logger.info("Dosya parametresi verilmedi. Örnek dosya seçildi: %s", target_path.name)
    return target_path


def _print_verbose_details(result: AnalysisResult) -> None:
    """`-v` ile istenen ayrıntıları ekrana yazar."""
    print("\n--- THREAT INTELLIGENCE ---")
    for ip, ip_results in result.threat_intel.items():
        print(f"\nIP: {ip}")
        for provider_result in ip_results:
            print(
                f"  {provider_result.source:<18} "
                f"Malicious={provider_result.is_malicious} "
                f"Score={provider_result.raw_score}"
            )

    if result.packets:
        print("\n--- İLK 3 PAKET (Dataclass Örneği) ---")
        for packet in result.packets[:3]:
            print(mask_evidence(str(packet)))

    if result.findings:
        print("\n--- THREAT FINDINGS ---")
        for finding in result.findings:
            print(finding)


def write_outputs(result: AnalysisResult, source_file: Path, formats: Sequence[str]) -> list[str]:
    """İstenen çıktıları yazar; üretilemeyen biçimlerin adlarını döndürür."""
    # Payload biçimlerden ÖNCE kurulur: SHA-256 özetini bir kez hesaplar ve
    # aynı değeri hem HTML raporuna hem de export'lara verir. Aksi halde
    # GB boyutundaki bir delil dosyası her çıktı için baştan sona okunurdu.
    payload = ExportPayload.build(
        statistics=result.statistics,
        findings=result.findings,
        threat_intel=result.threat_intel,
        source_file=source_file,
        analysis_duration=result.duration_seconds,
        details=result.details,
    )

    failed_formats = []
    if HTML_FORMAT in formats:
        try:
            report_path = Reporter().generate(
                statistics=result.statistics,
                findings=result.findings,
                threat_intel=result.threat_intel,
                source_file=source_file,
                analysis_duration=result.duration_seconds,
                sha256=payload.sha256,
                details=result.details,
            )
            logger.info("HTML raporu oluşturuldu: %s", report_path)
        except ReportGenerationError as error:
            # Öteki biçimler aynı analizden yine üretilir.
            logger.error("HTML raporu üretilemedi: %s", error)
            failed_formats.append(HTML_FORMAT)

    exported_paths, failed_exports = run_exporters(payload, formats)
    failed_formats += failed_exports
    for exported_path in exported_paths:
        logger.info("Export oluşturuldu: %s", exported_path)
    return failed_formats


def main() -> int:
    args = parse_arguments()
    setup_logging(args.verbose)
    print_banner()

    if args.config is not None:
        try:
            settings = read_settings(args.config)
        except SettingsError as error:
            logger.error("%s", error)
            return 1
        apply_settings(settings)
        logger.info("Ayar dosyası uygulandı: %s (%d ayar)", args.config, len(settings))

    target_path = resolve_target_path(args)
    if target_path is None:
        return 1

    try:
        logger.info("Hedef dosya: %s", target_path)
        result = analyze(target_path, use_intel=not args.no_intel, intel_limit=args.intel_limit)
        formats = resolve_export_formats(args.format)
        failed_formats = write_outputs(result, target_path, formats)

        logger.info(
            "İşlem %.2f saniyede tamamlandı. Ayrıştırılan paket sayısı: %d, bulgu: %d",
            result.duration_seconds,
            len(result.packets),
            len(result.findings),
        )
        if args.verbose:
            # `| head` ekranı kapatabilir; raporlar yazıldı, çıkış kodu aşağıda belirlenir.
            with suppress(OSError):
                _print_verbose_details(result)

        # Kısmi başarı sessizce "başarılı" sayılmaz: analistin ya da bir
        # betiğin, istediği çıktılardan birinin üretilmediğini çıkış kodundan
        # anlayabilmesi gerekir. Üretilebilen çıktılar yine de yerinde kalır.
        if failed_formats:
            logger.error(
                "Şu çıktı biçimleri üretilemedi: %s.%s",
                ", ".join(failed_formats),
                " Öteki çıktılar oluşturuldu." if len(failed_formats) < len(formats) else "",
            )
            return 1

        # Raporlar yazıldı ama eksik; başarısız export'la aynı kural geçerli.
        if result.details.failed_rules:
            logger.error(
                "Şu kurallar çalışmadı, rapor eksik: %s",
                ", ".join(failure.rule for failure in result.details.failed_rules),
            )
            return 1

        return 0

    except (FileNotFoundError, ValueError, RuntimeError) as e:
        logger.error("Analiz başarısız oldu: %s", e)
        return 1
    except Exception:
        logger.exception("Beklenmeyen bir hata oluştu.")
        return 1


def run() -> int:
    """`main`i çalıştırır; yarıda kesilme ve kapanan ekran traceback değil çıkış kodu üretir."""
    for stream in (sys.stdout, sys.stderr):
        # Ekranın kodlaması Türkçe harf taşımıyorsa araç daha açılışta çöküyordu.
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    code = 1
    try:
        if _IS_LOADING:
            signal.signal(signal.SIGINT, signal.default_int_handler)
        code = main()
    except KeyboardInterrupt:
        print("\nAnaliz kullanıcı tarafından durduruldu.", file=sys.stderr)
        return 130
    except BrokenPipeError:
        pass  # ekran analizden önce kapandı; kod 1 kalır
    try:
        if sys.stdout is not None:  # `>&-` ile kapatılmış olabilir
            sys.stdout.flush()
    except OSError:
        # Yorumlayıcı kapanırken aynı hatayı bir kez daha verip kodu 120 yapardı.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return code


if __name__ == "__main__":
    raise SystemExit(run())
