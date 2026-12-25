"""config: yan etkisiz içe aktarma ve rapora yazılan eşiklerin eksiksizliği."""

import ast
import json
import shutil
import subprocess
import sys
from pathlib import Path

import config

ROOT = Path(__file__).resolve().parent.parent


def _config_names_used_in(path: Path) -> set[str]:
    return {
        node.attr
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "config"
    }


def test_importing_config_creates_nothing(tmp_path):
    shutil.copytree(ROOT / "config", tmp_path / "config", ignore=shutil.ignore_patterns("__pycache__"))

    subprocess.run([sys.executable, "-B", "-c", "import config"], cwd=tmp_path, check=True)

    assert [p.name for p in tmp_path.iterdir()] == ["config"]


def test_every_setting_read_by_a_rule_is_reported():
    """Yeni kuralın eşiği rapora eklenmezse sonuç tekrarlanabilir olmaktan çıkar."""
    used = set().union(*(_config_names_used_in(p) for p in (ROOT / "modules" / "rules").glob("*.py")))

    assert used
    assert used <= set(config.current_settings())


def test_every_threat_intel_verdict_threshold_is_reported():
    used = {n for n in _config_names_used_in(ROOT / "modules" / "threat_intel.py") if n.endswith("_THRESHOLD")}

    assert used
    assert used <= set(config.current_settings())


def test_settings_reflect_current_values_and_are_json_safe(monkeypatch):
    monkeypatch.setattr(config, "SYN_FLOOD_PACKET_THRESHOLD", 7)

    settings = config.current_settings()

    assert settings["SYN_FLOOD_PACKET_THRESHOLD"] == 7
    assert settings["DNS_TUNNEL_MULTI_LABEL_SUFFIXES"] == sorted(config.DNS_TUNNEL_MULTI_LABEL_SUFFIXES)
    assert json.dumps(settings)
    assert all(config.setting_label(name) != name for name in settings)
