"""ESP-17 (2026-12-21): nenhum CSS proprio passa de 800 linhas e a
entrada importa as fatias na ordem da cascata original. Regressao do
monolito de 1.054 linhas fatiado nesta passada. O pico.min.css e
biblioteca de terceiros vendida localmente, fora do teto proprio.
"""
import os
import re

CSS_DIR = os.path.join(os.path.dirname(__file__), "..", "static", "css")


def test_nenhum_css_proprio_acima_de_800_linhas():
    for nome in sorted(os.listdir(CSS_DIR)):
        if not nome.endswith(".css") or nome == "pico.min.css":
            continue
        with open(os.path.join(CSS_DIR, nome), encoding="utf-8") as fh:
            linhas = len(fh.read().splitlines())
        assert linhas <= 800, f"{nome} tem {linhas} linhas (teto 800)"


def test_ordem_dos_imports_e_a_da_cascata_original():
    with open(os.path.join(CSS_DIR, "style.css"), encoding="utf-8") as fh:
        entrada = fh.read()
    assert re.findall(r'@import url\("([^"]+)"\);', entrada) == [
        "style-estrutura.css",
        "style-componentes.css",
    ]
