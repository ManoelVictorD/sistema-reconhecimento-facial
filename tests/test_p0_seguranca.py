"""Testes do P0 (2026-12-06): path traversal e open redirect (CodeQL).

Cobre as correções dos alertas de code scanning:
- 4x py/path-injection (routes.py + conftest.py)
- 1x py/url-redirection (routes.py)
- 2x py/incomplete-url-substring-sanitization (test_p1.py — parse de URL)
"""

import io
import os

import pytest

import routes as routes_module
from conftest import _FileStorage, make_image_bytes


# ---------------------------------------------------------------------------
# Open redirect: o helper só aceita caminho relativo no mesmo host
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "destino",
    [
        "https://evil.com/x",
        "http://evil.com",
        "//evil.com",
        "///evil.com",
        "/\\evil.com",
        "/\\/evil.com",
        "/%2Fevil.com",
        "/%5cevil.com",
        "javascript:alert(1)",
        "data:text/html,<script>",
        "",
    ],
)
def test_redirect_helper_rejects_external(destino):
    assert routes_module._redirecionamento_interno_seguro(destino) is False


@pytest.mark.parametrize("destino", ["/", "/listar_usuarios", "/admin_login?next=/x"])
def test_redirect_helper_accepts_internal(destino):
    assert routes_module._redirecionamento_interno_seguro(destino) is True


# ---------------------------------------------------------------------------
# Path traversal: o caminho resolvido tem que ficar dentro da pasta
# ---------------------------------------------------------------------------
def test_caminho_dentro_da_pasta_rejects_traversal(tmp_path):
    pasta = tmp_path / "uploads"
    pasta.mkdir()
    with pytest.raises(ValueError, match="fora da pasta"):
        routes_module._caminho_dentro_da_pasta(str(pasta / ".." / "fora.txt"), str(pasta))
    with pytest.raises(ValueError, match="fora da pasta"):
        routes_module._caminho_dentro_da_pasta("/etc/passwd", str(pasta))


def test_caminho_dentro_da_pasta_accepts_inside(tmp_path):
    pasta = tmp_path / "uploads"
    pasta.mkdir()
    dentro = routes_module._caminho_dentro_da_pasta(
        str(pasta / "foto.jpg"), str(pasta)
    )
    assert dentro == os.path.abspath(str(pasta / "foto.jpg"))


def test_upload_com_nome_traversal_fica_dentro_da_pasta(client, fotos_dir):
    """Nome de arquivo com ``../`` não escapa da pasta de uploads: o nome
    gerado é UUID + extensão, e o caminho é validado antes de salvar."""
    foto = _FileStorage(io.BytesIO(make_image_bytes()), "../../etc/passwd.jpg")
    caminho = routes_module._salvar_upload_temporario(foto, fotos_dir)
    assert os.path.commonpath([os.path.abspath(caminho), os.path.abspath(fotos_dir)]) == os.path.abspath(
        fotos_dir
    )
    assert os.path.exists(caminho)
    assert os.path.basename(caminho).endswith(".jpg")
    # Nada foi criado fora da pasta.
    assert not os.path.exists(os.path.join(fotos_dir, "..", "etc"))


def test_file_storage_stub_rejects_destino_fora_do_tmp(tmp_path):
    """O stub de upload dos testes também valida o destino (CodeQL)."""
    foto = _FileStorage(io.BytesIO(b"abc"), "foto.jpg")
    with pytest.raises(ValueError, match="fora do diretório temporário"):
        foto.save("/etc/passwd")


def test_nome_arquivo_seguro_rejects_extensao_fora_da_allowlist():
    """A extensão do nome gerado vem de um mapa fixo: extensão fora da
    allowlist não gera nome (e nenhum texto do usuário vira caminho)."""
    import utils as utils_module

    with pytest.raises(ValueError, match="Formato não permitido"):
        utils_module.nome_arquivo_seguro("foto.exe")
    with pytest.raises(ValueError, match="Formato não permitido"):
        utils_module.nome_arquivo_seguro("foto")
    assert utils_module.nome_arquivo_seguro("foto.PNG").endswith(".png")


# ---------------------------------------------------------------------------
# Open redirect: o destino vem da allowlist (constante), nunca do usuário
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "entrada,esperado",
    [
        ("/listar_usuarios", "/listar_usuarios"),
        ("/visualizar_logs", "/visualizar_logs"),
        ("/dashboard", "/dashboard"),
        ("/visualizar_logs?pagina=2", "/visualizar_logs"),
        ("//evil.com", "/listar_usuarios"),
        ("https://evil.com", "/listar_usuarios"),
        ("javascript:alert(1)", "/listar_usuarios"),
        ("", "/listar_usuarios"),
        ("/rota-que-nao-existe", "/listar_usuarios"),
    ],
)
def test_destino_redirect_seguro_allowlist(entrada, esperado):
    assert routes_module._destino_redirect_seguro(entrada) == esperado
