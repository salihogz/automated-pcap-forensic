# tests/test_settings_file.py
"""`--config`: eşiklerin ayar dosyasından değiştirilmesi."""
import json
import sys

import pytest

import config
import main
from modules import settings_file
from modules.analysis import analyze_packets
from modules.models import AnalysisDetails, PacketInfo
from modules.presentation import describe_changed_settings, describe_settings
from modules.settings_file import SettingsError, apply_settings, read_settings
from modules.threat_detector import ThreatDetector

DEFAULTS = {name: getattr(config, name) for name in config.current_settings()}
DEMO = config.SAMPLES_DIR / "malicious" / "demo_capture.pcapng"


@pytest.fixture(autouse=True)
def _restore_settings():
    yield
    apply_settings(DEFAULTS)


def _file(tmp_path, text: str | bytes):
    path = tmp_path / "ayar.toml"
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return path


def _scan(ports: int) -> list[PacketInfo]:
    return [
        PacketInfo(i, 1_700_000_000.0 + i, "10.0.0.1", "10.0.0.2", False, "IPv4", "TCP", None, 60, 50000, i + 1, "S")
        for i in range(ports)
    ]


def _toml(value) -> str:
    return json.dumps(sorted(value) if isinstance(value, frozenset) else value)


def test_every_reported_setting_accepts_its_own_default(tmp_path):
    """Yeni eklenen bir ayarın türü ya da adı denetime takılmamalı."""
    text = "\n".join(f"{name} = {_toml(value)}" for name, value in DEFAULTS.items())

    assert read_settings(_file(tmp_path, text)) == DEFAULTS


def test_values_keep_the_type_the_rules_expect(tmp_path):
    settings = read_settings(_file(tmp_path, """
        BEACON_MIN_REGULAR_RATIO = 1
        SLOWLORIS_PORTS = [80]
        DNS_TUNNEL_MULTI_LABEL_SUFFIXES = ["com.tr"]
    """))

    assert settings == {
        "BEACON_MIN_REGULAR_RATIO": 1.0, "SLOWLORIS_PORTS": (80,),
        "DNS_TUNNEL_MULTI_LABEL_SUFFIXES": frozenset({"com.tr"}),
    }
    assert type(settings["BEACON_MIN_REGULAR_RATIO"]) is float


def test_reading_changes_nothing_until_applied(tmp_path):
    settings = read_settings(_file(tmp_path, "PORT_SCAN_PORT_THRESHOLD = 5"))
    assert not [f for f in ThreatDetector().detect(_scan(5)) if f.rule_id == "SEC-PORT-SCAN-001"]

    apply_settings(settings)

    assert [f for f in ThreatDetector().detect(_scan(5)) if f.rule_id == "SEC-PORT-SCAN-001"]


@pytest.mark.parametrize(("text", "message"), [
    ("PORT_SCAN_PORT_TRESHOLD = 5", "Bilinmeyen ayar"),
    ("TOOL_VERSION = '9'", "Bilinmeyen ayar"),
    ("REPORTS_DIR = '/tmp'", "Bilinmeyen ayar"),
    ("[tarama]\nPORT_SCAN_PORT_THRESHOLD = 5", "Bilinmeyen ayar"),
    ("PORT_SCAN_PORT_THRESHOLD = '5'", "tam sayı olmalı"),
    ("PORT_SCAN_PORT_THRESHOLD = 5.0", "tam sayı olmalı"),
    ("PORT_SCAN_PORT_THRESHOLD = true", "tam sayı olmalı"),
    ("PORT_SCAN_PORT_THRESHOLD = 0", "sıfırdan büyük"),
    ("PORT_SCAN_PORT_THRESHOLD = -3", "sıfırdan büyük"),
    ("PORT_SCAN_PORT_THRESHOLD = 9999999999999", "en çok"),
    ("BEACON_MIN_REGULAR_RATIO = 1.5", "en çok 1"),
    ("BEACON_MIN_REGULAR_RATIO = nan", "sıfırdan büyük"),
    ("BEACON_MIN_REGULAR_RATIO = inf", "sıfırdan büyük"),
    ("BEACON_MIN_REGULAR_RATIO = true", "sayı olmalı"),
    ("DGA_ENTROPY_THRESHOLD = 9", "en çok 8"),
    ("EPHEMERAL_PORT_MIN = 70000", "en çok 65535"),
    ("SLOWLORIS_PORTS = 80", "liste"),
    ("SLOWLORIS_PORTS = []", "liste"),
    ("SLOWLORIS_PORTS = [80, 'a']", "tam sayı olmalı"),
    ("SLOWLORIS_PORTS = [80, 65536]", "en çok 65535"),
    ("TOR_USUAL_PORTS = [0]", "sıfırdan büyük"),
    ("CRYPTOMINING_POOL_DOMAINS = ['Havuz.com']", "küçük harfli"),
    ("CRYPTOMINING_POOL_DOMAINS = ['.havuz.com']", "küçük harfli"),
    ("CRYPTOMINING_POOL_DOMAINS = ['https://havuz.com']", "küçük harfli"),
    ("CRYPTOMINING_POOL_DOMAINS = [5]", "metin olmalı"),
    ("DNS_TUNNEL_SUSPICIOUS_QTYPES = ['txt']", "kayıt türü"),
    ("OLD_TLS_MIN_ACCEPTED_VERSION = '1.2'", "TLS 1.2"),
    ("TRACEROUTE_UDP_FIRST_PORT = 40000", "büyük olamaz"),
    ("SSH_ATTEMPT_MAX_SENT_BYTES = 100", "büyük olamaz"),
    ("PORT_SCAN_PORT_THRESHOLD = ", "TOML değil"),
    ("PORT_SCAN_PORT_THRESHOLD = 5\nPORT_SCAN_PORT_THRESHOLD = 6", "TOML değil"),
    (b"\xff\xfe", "TOML değil"),
    ("PORT_SCAN_PORT_THRESHOLD = " + "9" * 5000, "TOML değil"),
    ("PORT_SCAN_PORT_THRESHOLD = 0x" + "f" * 5000, "en çok"),
    ("BEACON_MIN_REGULAR_RATIO = -inf", "sıfırdan büyük"),
    ("a = " + "[" * 5000, "TOML değil"),
    ("#" * (settings_file._MAX_FILE_BYTES + 1), "çok büyük"),
])
def test_wrong_file_stops_with_a_clear_message(tmp_path, text, message):
    with pytest.raises(SettingsError, match=message):
        read_settings(_file(tmp_path, text))


@pytest.mark.parametrize("name", ["yok.toml", "."])
def test_unreadable_file_is_an_error(tmp_path, name):
    with pytest.raises(SettingsError, match="okunamadı"):
        read_settings(tmp_path / name)


@pytest.mark.parametrize("number", [1, 2, 10**12])
def test_extreme_numbers_do_not_crash_any_rule(number):
    """Denetimden geçen her sayıyla bütün kurallar çalışabilmeli."""
    from modules.parser import PCAPParser
    packets = PCAPParser(DEMO).parse()
    ports = {name for name in DEFAULTS if "PORT_MIN" in name or name.endswith(("_PORT", "_PORTS"))}
    apply_settings({n: number for n, v in DEFAULTS.items() if type(v) is int and n not in ports})

    detector = ThreatDetector()
    detector.detect(packets)

    assert detector.failed_rules == []


def test_defaults_are_not_marked_and_changes_are():
    unchanged = analyze_packets(_scan(3), use_intel=False).details
    assert unchanged.changed_settings == {}
    assert describe_changed_settings(unchanged) == ""

    apply_settings({"PORT_SCAN_PORT_THRESHOLD": 5, "SLOWLORIS_PORTS": (81, 82)})
    details = analyze_packets(_scan(3), use_intel=False).details

    assert details.changed_settings == {
        "PORT_SCAN_PORT_THRESHOLD": 15, "SLOWLORIS_PORTS": DEFAULTS["SLOWLORIS_PORTS"],
    }
    rows = dict(describe_settings(details))
    assert rows[config.setting_label("PORT_SCAN_PORT_THRESHOLD")] == "5 (DEĞİŞTİRİLDİ, varsayılan: 15)"
    assert rows[config.setting_label("SYN_SCAN_PORT_THRESHOLD")] == "10"
    assert "2 eşik" in describe_changed_settings(details)


def test_command_line_limit_is_marked_like_any_other_change():
    """`--intel-limit` dosyadan sonra uygulanır; işaret son kullanılan değere bakmalı (3. denetim)."""
    apply_settings({"THREAT_INTEL_MAX_IPS": 50})
    assert analyze_packets(_scan(3), use_intel=False, intel_limit=100).details.changed_settings == {}
    assert analyze_packets(_scan(3), use_intel=False, intel_limit=5).details.changed_settings == {
        "THREAT_INTEL_MAX_IPS": 100
    }


def test_long_change_list_is_shortened():
    changed = dict(list(DEFAULTS.items())[:8])
    text = describe_changed_settings(AnalysisDetails(settings=changed, changed_settings=changed))
    assert "8 eşik" in text and "ve 3 tane daha" in text


def _run(monkeypatch, tmp_path, *arguments) -> int:
    monkeypatch.setattr(config, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(config, "LOGS_DIR", tmp_path / "logs")
    monkeypatch.setattr(sys, "argv", ["main.py", "-f", str(DEMO), "--no-intel", *arguments])
    return main.main()


def test_command_line_marks_the_change_in_every_output(monkeypatch, tmp_path):
    path = _file(tmp_path, "PORT_SCAN_PORT_THRESHOLD = 16")

    assert _run(monkeypatch, tmp_path, "--config", str(path), "--format", "html", "json", "csv") == 0

    files = {p.suffix: p for p in (tmp_path / "reports").rglob("*") if p.suffix in (".html", ".json")}
    assert "Eşikler Değiştirildi" in files[".html"].read_text(encoding="utf-8")
    document = json.loads(files[".json"].read_text(encoding="utf-8"))
    assert document["changed_settings"] == {"PORT_SCAN_PORT_THRESHOLD": 15}
    assert document["settings"]["PORT_SCAN_PORT_THRESHOLD"] == 16
    csv_text = "".join(p.read_text(encoding="utf-8-sig") for p in (tmp_path / "reports").rglob("*.csv"))
    assert "setting_changed_default,PORT_SCAN_PORT_THRESHOLD,15" in csv_text


def test_command_line_stops_before_the_analysis(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(main, "analyze", lambda *_a, **_k: pytest.fail("analiz başlamamalıydı"))
    path = _file(tmp_path, "YANLIS_AD = 1")

    assert _run(monkeypatch, tmp_path, "--config", str(path)) == 1
    assert "Bilinmeyen ayar: 'YANLIS_AD'" in capsys.readouterr().out
    assert not (tmp_path / "reports").exists()
