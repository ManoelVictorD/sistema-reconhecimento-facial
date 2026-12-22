"""CVE-2026-137940 (Pillow ImageMath): prova executavel de nao-uso.

O CVE exige ImageMath com divisao/modulo por -1 sobre imagem modo "I"
(INT32_MIN, via TIFF artesanal). Este app nao importa ImageMath em
nenhum arquivo e so aceita upload png/jpg/jpeg (TIFF fora da
allowlist), logo o codigo vulneravel nao e alcancavel. Se alguem
introduzir ImageMath ou liberar TIFF, este teste reprova e o alerta
Dependabot dispensado como vulnerable_code_not_used tem que ser
reaberto/reavaliado na mesma passada.
"""

import re
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
IGNORAR = {".git", "node_modules", "__pycache__", ".venv", "venv"}


def _fontes():
    for caminho in RAIZ.rglob("*.py"):
        if any(parte in IGNORAR for parte in caminho.parts):
            continue
        if caminho.name == Path(__file__).name:
            continue
        yield caminho


def test_imagemath_nao_e_usado_em_nenhum_arquivo():
    padrao = re.compile(r"\bImageMath\b|from\s+PIL\s+import\s+[^\n]*\bImageMath\b")
    ofensores = [
        str(c.relative_to(RAIZ)) for c in _fontes() if padrao.search(c.read_text(encoding="utf-8", errors="ignore"))
    ]
    assert ofensores == [], f"ImageMath introduzido (CVE-2026-137940): {ofensores}"


def test_tiff_renomeado_para_png_e_rejeitado_pelo_conteudo(tmp_path):
    """A allowlist vale pelo conteudo: TIFF com nome .png nao entra."""
    import pytest
    from PIL import Image

    import utils

    caminho = tmp_path / "foto.png"
    Image.new("I", (4, 4)).save(caminho, format="TIFF")
    with pytest.raises(ValueError, match="Formato de imagem"):
        utils.validar_imagem(str(caminho))


def test_png_e_jpeg_reais_sao_aceitos(tmp_path):
    from PIL import Image

    import utils

    for nome, formato in [("foto.png", "PNG"), ("foto.jpg", "JPEG")]:
        caminho = tmp_path / nome
        Image.new("RGB", (8, 8), (120, 80, 60)).save(caminho, format=formato)
        utils.validar_imagem(str(caminho))  # nao levanta


def test_upload_nao_aceita_tiff():
    utils = (RAIZ / "utils.py").read_text(encoding="utf-8")
    m = re.search(r"ALLOWED_EXTENSIONS\s*=\s*\{([^}]*)\}", utils)
    assert m, "ALLOWED_EXTENSIONS nao encontrada em utils.py"
    extensoes = {e.strip().strip("\"'") for e in m.group(1).split(",") if e.strip()}
    assert extensoes <= {"png", "jpg", "jpeg"}, extensoes
    assert not (extensoes & {"tif", "tiff"}), extensoes
