"""Rapor katmanındaki ve kural paketindeki bağımlılık yönünü korur.

`reporter.py` bir zamanlar 1556 satırdı ve JSON/CSV çıktıları TI uzlaşısını
almak için HTML üreticisini (Jinja2 + matplotlib) içe aktarıyordu. Bu testler
hesap modüllerinin yeniden reporter'a bağlanmasını engeller.
"""

import ast
import importlib
from pathlib import Path

import pytest

from modules.rules import RULES

MODULES_DIR = Path(__file__).resolve().parent.parent / "modules"


def _imports(path: Path) -> set[str]:
    """Dosyadaki (fonksiyon içindekiler dahil) içe aktarılan modül adları."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


@pytest.mark.parametrize(
    "path", sorted(MODULES_DIR.rglob("*.py")), ids=lambda p: str(p.relative_to(MODULES_DIR))
)
def test_no_module_depends_on_reporter(path: Path):
    """Reporter zincirin sonudur; onu yalnızca main.py kullanır."""
    assert "modules.reporter" not in _imports(path)


@pytest.mark.parametrize("name", ["risk", "integrity", "intel_consensus", "presentation"])
def test_calculation_modules_do_not_load_rendering_libraries(name: str):
    """Risk, uzlaşı ve biçimlendirme; çizim ya da şablon kütüphanesi istemez."""
    roots = {imported.split(".")[0] for imported in _imports(MODULES_DIR / f"{name}.py")}

    assert not roots & {"matplotlib", "jinja2", "reportlab"}
    assert "modules.charts" not in _imports(MODULES_DIR / f"{name}.py")


def test_analysis_is_usable_without_cli_or_output_layers():
    """Arayüz ve canlı analiz akışı `main` ya da rapor katmanı olmadan çağırabilmeli."""
    imported = _imports(MODULES_DIR / "analysis.py")

    assert not imported & {"main", "argparse", "modules.reporter", "modules.exporters", "modules.charts"}


RULE_FILES = sorted(
    path for path in (MODULES_DIR / "rules").glob("*.py")
    if any(
        isinstance(node, ast.FunctionDef) and node.name.startswith("detect_")
        for node in ast.parse(path.read_text(encoding="utf-8")).body
    )
)


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.stem)
def test_rule_files_are_independent(path: Path):
    """Bir kural ailesi motoru ya da başka bir aileyi içe aktarmaz; ortak kod yardımcı modüldedir."""
    others = {f"modules.rules.{other.stem}" for other in RULE_FILES if other != path}

    assert not _imports(path) & (others | {"modules.threat_detector"})


def test_every_rule_function_is_registered():
    """Yazılıp `RULES` listesine eklenmeyen kural hiç çalışmaz ve bunu kimse fark etmez."""
    defined = {
        function
        for path in RULE_FILES
        for name, function in vars(importlib.import_module(f"modules.rules.{path.stem}")).items()
        if name.startswith("detect_")
    }

    assert defined
    assert defined == set(RULES)
    assert len(RULES) == len(set(RULES))
