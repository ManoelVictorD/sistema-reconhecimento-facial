"""Gate ESP-16 (2026-12-23): cores forcadas reais no CSS carregado."""
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]


def test_forced_colors_com_cores_do_sistema_e_foco():
    css = (RAIZ / "static/css/style-componentes.css").read_text(encoding="utf-8")
    assert "@media (forced-colors: active)" in css
    bloco = css[css.index("@media (forced-colors: active)"):]
    assert len(bloco) > 400
    for trecho in ("outline: 3px solid Highlight", ":focus-visible",
                   "CanvasText", "ButtonText", "LinkText", "GrayText",
                   "forced-color-adjust: auto"):
        assert trecho in bloco, trecho
    assert "forced-color-adjust: none" not in css
