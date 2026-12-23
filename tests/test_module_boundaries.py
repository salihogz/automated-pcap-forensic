"""Rapor katmanındaki modüllerin bağımlılık yönünü korur.

`reporter.py` bir zamanlar 1556 satırdı ve JSON/CSV çıktıları TI uzlaşısını
almak için HTML üreticisini (Jinja2 + matplotlib) içe aktarıyordu. Bu testler
hesap modüllerinin yeniden reporter'a bağlanmasını engeller.
"""

import ast
from pathlib import Path

import pytest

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
