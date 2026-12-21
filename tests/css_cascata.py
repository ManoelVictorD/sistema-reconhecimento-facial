"""Le a cascata completa de static/css/style.css (ESP-17, 2026-12-21).

A entrada importa as fatias por responsabilidade; os testes que
conferem regras do CSS servido leem a entrada mais as fatias, na
ordem dos imports, que e a ordem original da cascata.
"""
import os
import re

_CSS_DIR = os.path.join(os.path.dirname(__file__), "..", "static", "css")


def ler_css_cascata():
    with open(os.path.join(_CSS_DIR, "style.css"), encoding="utf-8") as fh:
        entrada = fh.read()
    fatias = re.findall(r'@import url\("([^"]+)"\);', entrada)
    if not fatias:
        raise AssertionError("style.css sem fatias importadas")
    partes = [entrada]
    for nome in fatias:
        with open(os.path.join(_CSS_DIR, nome), encoding="utf-8") as fh:
            partes.append(fh.read())
    return "".join(partes)
