"""Regressão da auditoria especializada de 2026-12-17.

Erro real capturado (desktop/tablet/mobile): o subtítulo #64748b sobre o
gradiente azul do cartão tinha contraste de 1,09–1,29:1 (ilegível) e o
input de arquivo (0,1px, opaco) não mostrava foco de teclado. Estes
testes travam a correção no CSS servido.
"""
import os
import re

CSS = open(
    os.path.join(os.path.dirname(__file__), "..", "static", "css", "style.css"),
    encoding="utf-8",
).read()
TOKENS = open(
    os.path.join(os.path.dirname(__file__), "..", "static", "css", "tokens.css"),
    encoding="utf-8",
).read()


def _luminancia(hexcor):
    canais = [int(hexcor[i : i + 2], 16) / 255 for i in (0, 2, 4)]
    canais = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in canais]
    return 0.2126 * canais[0] + 0.7152 * canais[1] + 0.0722 * canais[2]


def _contraste(a, b):
    la, lb = _luminancia(a), _luminancia(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def test_gradientes_do_cartao_passam_aa_com_texto_branco():
    for nome in ("login", "cadastro", "acesso", "admin", "log"):
        m = re.search(rf"--srf-{nome}-gradient: linear-gradient\(135deg, #([0-9a-f]{{6}}), #([0-9a-f]{{6}})\)", TOKENS)
        assert m, nome
        for tom in m.groups():
            assert _contraste("ffffff", tom) >= 4.5, (nome, tom)


def test_texto_do_cartao_e_claro_sobre_o_gradiente():
    assert ".form-wrapper { color: #fff; }" in CSS
    assert ".form-wrapper .subtitle" in CSS


def test_foco_de_teclado_visivel_no_upload_e_movimento_reduzido():
    assert ".inputfile:focus-visible + .file-label" in CSS
    assert "prefers-reduced-motion: reduce" in CSS
