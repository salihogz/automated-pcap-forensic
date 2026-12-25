# tests/test_audit3_outputs.py
"""Üçüncü denetimin çıktı, komut satırı ve kurulum bulguları: rapor her durumda ya bütün yazılır ya söylenir."""
import csv
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import requests

import config
import main
from modules.atomic_write import replace_when_done, write_text
from modules.exporters.base import ExportPayload
from modules.exporters.csv_exporter import CSVExporter, _defuse_formula
from modules.exporters.json_exporter import JSONExporter
from modules.models import AnalysisDetails, GeneralStatistics, PacketInfo, RuleFailure
from modules.presentation import prepare_findings_for_template
from modules.settings_file import SettingsError, read_settings
from modules.statistics import build_general_statistics
from modules.threat_detector import ThreatDetector
from modules.threat_intel import AlienVaultOTXProvider, _parse_iso8601

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "samples" / "malicious" / "demo_capture.pcapng"


@pytest.fixture
def project(tmp_path):
    """Aracın yazılabilir klasörleri boş, `.env`siz bir kopyası."""
    folder = tmp_path / "arac"
    folder.mkdir()
    for name in ("config", "modules", "templates"):
        shutil.copytree(ROOT / name, folder / name, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ROOT / "main.py", folder)
    return folder


def _command(*options):
    return [sys.executable, "-W", "ignore", "main.py", "--no-intel", "-f", str(DEMO), *options]


def _run(folder, *options, **environment):
    return subprocess.run(
        _command(*options), cwd=folder, capture_output=True, env=os.environ | environment, timeout=120, check=False,
    )


def _outputs(folder):
    return {path.suffix for path in folder.glob("reports/*/*_report.*")}


# --- komut satırı ---

def test_unwritable_html_does_not_stop_the_other_formats(project):
    assert _run(project, "--format", "all").returncode == 0
    html, = project.glob("reports/*/*.html")
    before = html.read_bytes()
    for path in project.glob("reports/*/*"):
        if path != html:
            path.unlink()
    html.chmod(0o444)
    result = _run(project, "--format", "all")
    if os.geteuid() == 0:
        pytest.skip("root salt okunur dosyaya da yazar")
    assert result.returncode == 1
    assert b"Traceback" not in result.stdout + result.stderr
    assert "HTML raporu üretilemedi" in result.stdout.decode()
    assert _outputs(project) == {".html", ".json", ".pdf"}
    assert html.read_bytes() == before


def test_unusable_log_folder_does_not_stop_the_analysis(project):
    (project / "logs").write_text("klasör değil")
    result = _run(project)
    assert result.returncode == 0
    assert result.stderr == b""
    assert "Günlük dosyası açılamadı" in result.stdout.decode()
    assert _outputs(project) == {".html"}


def test_screen_that_cannot_show_turkish_letters(project):
    result = _run(project, PYTHONIOENCODING="cp1252")
    assert result.returncode == 0
    assert result.stderr == b""


def test_closed_pipe_is_silent_and_keeps_the_exit_code(project):
    process = subprocess.Popen(
        _command("-v"), cwd=project, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    process.stdout.readline()
    process.stdout.close()
    errors = process.stderr.read()
    process.stderr.close()
    assert process.wait(120) == 0
    assert errors == b""
    assert _outputs(project) == {".html"}


# Süreç kendine tam o anda Ctrl+C gönderir. Dışarıdan süreyle gönderilen sinyal, makinenin hızına
# göre yüklemeye ya da bitmiş bir analize denk geliyor ve test rastgele düşüyordu.
_STOP_IN_ANALYSIS = """
import os, signal, sys, time
import main
def analyze(*args, **kwargs):
    os.kill(os.getpid(), signal.SIGINT)
    time.sleep(60)
main.analyze = analyze
sys.exit(main.run())
"""
_STOP_WHILE_LOADING = """
import os, runpy, signal, sys, time
class Stop:
    def find_spec(self, name, path=None, target=None):
        if name == "modules.analysis":
            os.kill(os.getpid(), signal.SIGINT)
            time.sleep(60)
sys.meta_path.insert(0, Stop())
sys.path.insert(0, "")
runpy.run_path("main.py", run_name="__main__")
"""


@pytest.mark.skipif(sys.platform == "win32", reason="SIGINT gönderilemez")
@pytest.mark.parametrize("script", [_STOP_IN_ANALYSIS, _STOP_WHILE_LOADING], ids=["analiz", "yükleme"])
def test_ctrl_c_is_not_a_traceback(project, script):
    options = _command()[_command().index("main.py") + 1:]
    result = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", script, *options], cwd=project, capture_output=True, timeout=50,
        check=False,
    )
    assert result.returncode == 130
    assert b"Traceback" not in result.stderr
    assert "durduruldu" in result.stderr.decode()


def test_only_the_project_env_file_is_loaded(project):
    (project.parent / ".env").write_text("VT_API_KEY=yabanci\n")
    environment = {name: value for name, value in os.environ.items() if name != "VT_API_KEY"}
    command = [sys.executable, "-W", "ignore", "-c", "import main, os; print(os.environ.get('VT_API_KEY'))"]
    result = subprocess.run(command, cwd=project, capture_output=True, text=True, env=environment, check=False)
    assert result.stdout.strip() == "None"


def test_wrong_number_is_explained_in_turkish(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["main.py", "--intel-limit", "abc"])
    with pytest.raises(SystemExit):
        main.parse_arguments()
    assert "tam sayı olmalı" in capsys.readouterr().err


# --- yazma ---

def test_interrupted_write_keeps_the_old_file(tmp_path):
    target = tmp_path / "rapor.html"
    target.write_text("sağlam", encoding="utf-8")
    with pytest.raises(OSError, match="dolu"), replace_when_done(target) as temporary:
        temporary.write_text("yarım")
        raise OSError("disk dolu")
    assert target.read_text(encoding="utf-8") == "sağlam"
    assert list(tmp_path.iterdir()) == [target]


def test_invalid_character_is_escaped_not_fatal(tmp_path):
    write_text(tmp_path / "a.txt", "ı\ud800")
    assert (tmp_path / "a.txt").read_bytes() == "ı\\ud800".encode()


def test_rewriting_keeps_the_permissions_and_the_link(tmp_path):
    target = tmp_path / "rapor.html"
    target.write_text("eski")
    target.chmod(0o600)
    link = tmp_path / "bag.html"
    link.symlink_to(target)
    write_text(link, "yeni")
    assert link.is_symlink()
    assert target.read_text() == "yeni"
    assert target.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(sys.platform == "win32", reason="kabuk yönlendirmesi")
def test_closed_and_full_screen(project):
    for redirect in (">&-", ">/dev/full"):
        command = ["sh", "-c", f'exec "$@" {redirect}', "sh", *_command()]
        result = subprocess.run(command, cwd=project, stderr=subprocess.PIPE, timeout=120, check=False)
        assert b"Traceback" not in result.stderr, redirect
        assert _outputs(project) == {".html"}


# --- içerik ---

def _payload(**fields):
    options = {"statistics": build_general_statistics([]), "findings": [], "threat_intel": {}, "source_file": DEMO,
               "analysis_duration": 1.0} | fields
    return ExportPayload.build(**options)


@pytest.mark.parametrize("cell", [";=1+1;", 'a;"=1+1"', "a\t@SUM(1)", "a\n=1+1", ";-1+1", "a;'+1"])
def test_formula_after_an_inner_separator_is_defused(cell):
    # Ayraç `;`, sekme ya da satır sonu sayılınca hiçbir parça formül olarak başlamamalı.
    assert not [part for part in re.split(r"[;\t\n]", _defuse_formula(cell)) if part.lstrip('"')[:1] in tuple("=+-@")]


def test_ordinary_text_keeps_its_separators():
    assert _defuse_formula("a; b=1; c-2") == "a; b=1; c-2"


def test_json_and_csv_say_that_the_analysis_is_incomplete(tmp_path):
    payload = _payload(details=AnalysisDetails(failed_rules=(RuleFailure("detect_x", "ValueError"),)))
    document, = JSONExporter().export(payload, tmp_path)
    assert json.loads(document.read_text())["risk_summary"]["risk_level_text"] == "TEMİZ (analiz eksik)"
    CSVExporter().export(payload, tmp_path)
    table, = tmp_path.glob("*_statistics.csv")
    rows = {tuple(row[:2]): row[2] for row in csv.reader(table.open(encoding="utf-8-sig"))}
    assert rows["risk", "risk_level"] == "TEMİZ (analiz eksik)"
    assert rows["risk", "risk_score"] == "0"
    assert rows["risk", "total_findings"] == "0"


def test_community_tag_cannot_break_or_disguise_a_report():
    session = MagicMock(spec=requests.Session)
    response = session.request.return_value
    response.status_code, response.headers = 200, {}
    response.json.return_value = {"pulse_info": {"count": 1, "pulses": [{"tags": ["\ud800", "a\u202eb"]}]}}
    result = AlienVaultOTXProvider(session, "x").query("1.1.1.1")
    assert set(result.categories) == {"\\ud800", "a\\u202eb"}


def test_provider_time_is_converted_to_utc():
    assert _parse_iso8601("2026-01-01T12:00:00+05:00").isoformat() == "2026-01-01T07:00:00+00:00"
    assert _parse_iso8601("2026-01-01T12:00:00").isoformat() == "2026-01-01T12:00:00+00:00"


def _packet(**fields) -> PacketInfo:
    options = {
        "id": 1, "epoch_time": 1.7e9, "src_ip": "9.9.9.9", "dst_ip": "10.0.0.1", "is_ipv6": False,
        "network_protocol": "IPv4", "transport_protocol": "UDP", "application_protocol": "DNS", "length": 90,
        "src_port": 53, "dst_port": 5000, "tcp_flags": None,
    } | fields
    return PacketInfo(**options)


def test_host_name_cannot_carry_invisible_characters():
    statistics: GeneralStatistics = build_general_statistics([_packet(dns_answers=(("1.2.3.4", "a\u202emoc\x1b"),))])
    assert statistics.ip_hostname_map == {"1.2.3.4": "a\\u202emoc\\x1b"}


def test_web_finding_does_not_speak_of_dhcp():
    from modules.app_layer.http import read_http

    app = read_http(b"GET /?id=1%27%20UNION%20SELECT%201,2--%20- HTTP/1.1\r\n\r\n")
    packet = _packet(transport_protocol="TCP", application_protocol="HTTP", src_port=4000, dst_port=80, tcp_flags="PA",
                     app=app)
    rows = prepare_findings_for_template(ThreatDetector().detect([packet]), {})
    text = str(rows)
    assert "İstek Sayısı" in text
    assert "DHCP" not in text


# --- ayar dosyası ve depo ---

def test_settings_file_with_a_byte_order_mark(tmp_path):
    path = tmp_path / "a.toml"
    path.write_bytes(b"\xef\xbb\xbfWEB_LOGIN_ATTEMPT_THRESHOLD = 7\n")
    assert read_settings(path) == {"WEB_LOGIN_ATTEMPT_THRESHOLD": 7}


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO yok")
def test_pipe_as_settings_file_does_not_wait_forever(tmp_path):
    os.mkfifo(tmp_path / "a.toml")
    with pytest.raises(SettingsError, match="sıradan bir dosya değil"):
        read_settings(tmp_path / "a.toml")


@pytest.mark.skipif(not (ROOT / ".git").exists() or shutil.which("git") is None, reason="git deposu değil")
def test_every_supported_capture_type_is_ignored_by_git():
    names = [f"samples/{name}" for ext in config.SUPPORTED_EXTENSIONS for name in (f"a{ext}", f"A{ext.upper()}")]
    names += ["samples/a.pcap.gz", "samples/a.cap.gz", "samples/.env"]
    result = subprocess.run(["git", "check-ignore", *names], cwd=ROOT, capture_output=True, text=True, check=False)
    assert result.stdout.split() == names
