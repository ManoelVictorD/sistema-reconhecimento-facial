"""Teste de fumaça original — 43 checagens (§6 do AUDIT-FIX-REPORT.md).

Cobre: importação do app, registro de rotas, ``init_db`` idempotente,
validação de upload, resize com proporção, gravação de logs, cadastro
(sucesso / sem rosto / 2 rostos), acesso (reconhecido / desconhecido /
remoção do temporário), login admin (correto / errado / bloqueio após
5 tentativas / open redirect / ``next`` interno), área admin protegida
(sem token / com token / sem expor encoding), remoção de inexistente,
paginação inválida, dashboard sem sessão e templates.
"""

import io
import os
import re
import time

import pytest

import models
import routes as routes_module
import utils as utils_module
from conftest import (
    ADMIN_PASSWORD,
    ADMIN_USERNAME,
    REPO_ROOT,
    cadastrar,
    contar_logs,
    contar_usuarios,
    fotos_vazias,
    listar_logs,
    login_admin,
    make_image_bytes,
    make_invalid_image_bytes,
)

TEMPLATES_DIR = os.path.join(REPO_ROOT, "templates")


# ---------------------------------------------------------------------------
# App / rotas / banco
# ---------------------------------------------------------------------------
def test_app_imports_and_registers_routes(client):
    endpoints = {name for _r, _m, _f, name in client.app.routes}
    for esperado in (
        "index",
        "cadastro",
        "acesso",
        "admin_login",
        "admin_logout",
        "listar_usuarios",
        "remover_usuario",
        "visualizar_logs",
        "dashboard",
        "sair",
    ):
        assert esperado in endpoints


def test_index_redirects_to_acesso(client):
    resp = client.get("/")
    assert resp.status_code == 302
    assert resp.location == "/acesso"


def test_acesso_get_renders(client):
    resp = client.get("/acesso")
    assert resp.status_code == 200
    assert client.last_template == "acesso.html"


def test_cadastro_get_renders(client):
    login_admin(client)
    resp = client.get("/cadastro")
    assert resp.status_code == 200
    assert client.last_template == "cadastro.html"


def test_admin_login_get_renders(client):
    resp = client.get("/admin_login")
    assert resp.status_code == 200
    assert client.last_template == "admin_login.html"


def test_init_db_idempotent():
    models.init_db()
    models.init_db()  # segunda chamada não pode falhar
    with models.get_db_connection() as conn:
        tabelas = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    assert {"usuarios", "logs_acesso"} <= tabelas


def test_init_db_creates_tables_and_index():
    models.init_db()
    with models.get_db_connection() as conn:
        idx = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='index' AND name='idx_logs_data_hora'"
        ).fetchone()
        colunas = [
            row[1]
            for row in conn.execute("PRAGMA table_info(usuarios)").fetchall()
        ]
    assert idx is not None
    assert colunas == ["id", "nome", "encoding_rosto", "data_cadastro",
                       "consentimento_base_legal", "consentimento_versao_termo",
                       "consentimento_em", "foto_dhash"]


# ---------------------------------------------------------------------------
# Upload: validação, nome seguro, resize
# ---------------------------------------------------------------------------
def test_arquivo_permitido_valid():
    for nome in ("foto.jpg", "foto.JPG", "foto.jpeg", "foto.png", "foto.PNG"):
        assert utils_module.arquivo_permitido(nome)


def test_arquivo_permitido_invalid():
    for nome in ("foto.exe", "foto.html", "foto", "foto.gif", "foto.jpg.exe", ""):
        assert not utils_module.arquivo_permitido(nome)


def test_nome_arquivo_seguro_uuid():
    nome1 = utils_module.nome_arquivo_seguro("minha-foto.jpg")
    nome2 = utils_module.nome_arquivo_seguro("minha-foto.jpg")
    assert nome1.endswith(".jpg")
    assert "minha-foto" not in nome1  # nome original nunca é reutilizado
    assert nome1 != nome2  # único por upload
    assert re.fullmatch(r"[0-9a-f]{32}\.jpg", nome1)


def test_validar_imagem_valid(tmp_path):
    caminho = tmp_path / "ok.png"
    caminho.write_bytes(make_image_bytes())
    utils_module.validar_imagem(str(caminho))  # não levanta


def test_validar_imagem_invalid(tmp_path):
    caminho = tmp_path / "ruim.jpg"
    caminho.write_bytes(make_invalid_image_bytes())
    with pytest.raises(ValueError, match="não é uma imagem válida"):
        utils_module.validar_imagem(str(caminho))


def test_resize_preserves_aspect_ratio(tmp_path):
    caminho = tmp_path / "larga.png"
    caminho.write_bytes(make_image_bytes(width=400, height=200))
    img = utils_module.resize_image(str(caminho))
    assert img.size == (300, 150)  # proporção 2:1 mantida, sem distorção


def test_resize_converts_to_rgb(tmp_path):
    from PIL import Image

    caminho = tmp_path / "rgba.png"
    buf = io.BytesIO()
    Image.new("RGBA", (400, 200), (255, 0, 0, 128)).save(buf, "PNG")
    caminho.write_bytes(buf.getvalue())
    img = utils_module.resize_image(str(caminho))
    assert img.mode == "RGB"


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------
def test_registrar_log_writes_row():
    utils_module.registrar_log("ACESSO", "SUCESSO", "teste de log")
    assert contar_logs() == 1
    row = listar_logs()[0]
    assert row["tipo_operacao"] == "ACESSO"
    assert row["status"] == "SUCESSO"
    assert row["detalhes"] == "teste de log"


def test_registrar_log_never_raises(monkeypatch):
    def _quebrado(*args, **kwargs):
        raise RuntimeError("banco indisponível")

    monkeypatch.setattr(utils_module, "get_db_connection", _quebrado)
    utils_module.registrar_log("ACESSO", "SUCESSO", "não pode derrubar o app")


# ---------------------------------------------------------------------------
# Cadastro
# ---------------------------------------------------------------------------
def test_cadastro_success(client):
    resp = cadastrar(client, nome="Maria Silva")
    assert resp.status_code == 302
    assert resp.location == "/cadastro"
    assert any("cadastrado com sucesso" in m for m in client.flashed_messages())
    assert contar_usuarios() == 1
    assert fotos_vazias()  # o temporário é apagado no sucesso


def test_cadastro_no_face(client, monkeypatch):
    import face_recognition

    monkeypatch.setattr(face_recognition, "face_count", 0)
    resp = cadastrar(client)
    assert resp.status_code == 302
    assert any("Nenhum rosto detectado" in m for m in client.flashed_messages())
    assert contar_usuarios() == 0
    assert fotos_vazias()


def test_cadastro_two_faces(client, monkeypatch):
    import face_recognition

    monkeypatch.setattr(face_recognition, "face_count", 2)
    resp = cadastrar(client)
    assert any("Múltiplos rostos" in m for m in client.flashed_messages())
    assert contar_usuarios() == 0
    assert fotos_vazias()


def test_cadastro_short_name(client):
    resp = cadastrar(client, nome="Al")
    assert any("Nome inválido" in m for m in client.flashed_messages())
    assert contar_usuarios() == 0
    assert fotos_vazias()  # nada chega a ser salvo


def test_cadastro_invalid_extension(client):
    login_admin(client)
    resp = client.post(
        "/cadastro",
        data={"nome": "Maria Silva", "foto": (io.BytesIO(make_image_bytes()), "foto.exe"),
              "consentimento": "aceito"},
    )
    assert any("Formato não permitido" in m for m in client.flashed_messages())
    assert contar_usuarios() == 0
    assert fotos_vazias()


# ---------------------------------------------------------------------------
# Acesso biométrico
# ---------------------------------------------------------------------------
def test_acesso_recognized(client):
    cadastrar(client, nome="Maria Silva")
    resp = client.post(
        "/acesso",
        data={"foto": (io.BytesIO(make_image_bytes(color="blue")), "foto.png")},
    )
    assert resp.status_code == 302
    assert resp.location == "/dashboard"
    assert client.session.get("user_id") == 1
    assert client.session.get("user_nome") == "Maria Silva"


def test_acesso_unknown_face(client, monkeypatch):
    import face_recognition

    cadastrar(client, nome="Maria Silva")
    monkeypatch.setattr(face_recognition, "encoding", [0.9] * 128)
    resp = client.post(
        "/acesso",
        data={"foto": (io.BytesIO(make_image_bytes()), "foto.png")},
    )
    assert resp.status_code == 302
    assert resp.location == "/acesso"
    assert any("não reconhecido" in m for m in client.flashed_messages())
    assert "user_id" not in client.session


def test_acesso_no_face(client, monkeypatch):
    import face_recognition

    monkeypatch.setattr(face_recognition, "face_count", 0)
    resp = client.post(
        "/acesso",
        data={"foto": (io.BytesIO(make_image_bytes()), "foto.png")},
    )
    assert any("Nenhum rosto detectado" in m for m in client.flashed_messages())
    assert "user_id" not in client.session


def test_acesso_deletes_temp_on_success(client):
    cadastrar(client, nome="Maria Silva")
    client.post(
        "/acesso",
        data={"foto": (io.BytesIO(make_image_bytes()), "foto.png")},
    )
    assert fotos_vazias()


# ---------------------------------------------------------------------------
# Login admin
# ---------------------------------------------------------------------------
def test_admin_login_correct(client):
    resp = login_admin(client)
    assert resp.status_code == 302
    assert resp.location == "/listar_usuarios"
    assert "jwt_token" in client.session
    assert client.session.get("is_admin") is True


def test_admin_login_wrong_password(client):
    resp = login_admin(client, password="errada")
    assert resp.status_code == 200
    assert any("Credenciais inválidas" in m for m in client.flashed_messages())
    assert "jwt_token" not in client.session


def test_admin_login_wrong_user(client):
    resp = login_admin(client, username="outro")
    assert any("Credenciais inválidas" in m for m in client.flashed_messages())
    assert "jwt_token" not in client.session


def test_admin_login_lockout_after_5_attempts(client):
    for _ in range(5):
        login_admin(client, password="errada")
    resp = login_admin(client, password="errada")
    assert any("Muitas tentativas" in m for m in client.flashed_messages())
    # Mesmo a senha certa fica bloqueada durante o lockout.
    resp = login_admin(client)
    assert any("Muitas tentativas" in m for m in client.flashed_messages())
    assert "jwt_token" not in client.session


def test_admin_login_lockout_expires(client):
    for _ in range(5):
        login_admin(client, password="errada")
    registro = routes_module._tentativas_login["127.0.0.1"]
    registro["bloqueado_ate"] = time.time() - 1  # bloqueio expirado
    resp = login_admin(client)
    assert resp.location == "/listar_usuarios"
    assert "jwt_token" in client.session


def test_admin_login_lockout_progressivo(client):
    """Camada adicional 2026-12-06: o 2º bloqueio dura o dobro (10 min)."""
    import time as _time

    for _ in range(5):
        login_admin(client, password="errada")
    registro = routes_module._tentativas_login["127.0.0.1"]
    assert registro["bloqueios"] == 1
    registro["bloqueado_ate"] = _time.time() - 1  # 1º bloqueio expirado
    for _ in range(5):
        login_admin(client, password="errada")
    registro = routes_module._tentativas_login["127.0.0.1"]
    assert registro["bloqueios"] == 2
    duracao = registro["bloqueado_ate"] - _time.time()
    assert 590 < duracao <= 600  # 10 minutos (5 min x 2)


def test_cadastro_nome_muito_longo_rejeitado(client):
    """Camada adicional 2026-12-06: nome acima de 100 caracteres é rejeitado."""
    login_admin(client)
    resp = client.post("/cadastro", data={"nome": "A" * 101, "consentimento": "aceito"})
    assert resp.status_code == 302
    assert any("Nome inválido" in m for m in client.flashed_messages())


def test_admin_login_open_redirect_blocked(client):
    resp = client.post(
        "/admin_login?next=https://evil.com",
        data={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
    )
    assert resp.location == "/listar_usuarios"
    resp = client.post(
        "/admin_login?next=//evil.com",
        data={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
    )
    assert resp.location == "/listar_usuarios"


def test_admin_login_next_internal(client):
    resp = client.post(
        "/admin_login?next=/visualizar_logs",
        data={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
    )
    assert resp.location == "/visualizar_logs"


# ---------------------------------------------------------------------------
# Área admin / remoção / paginação / dashboard
# ---------------------------------------------------------------------------
def test_admin_area_requires_login(client):
    resp = client.get("/listar_usuarios")
    assert resp.status_code == 302
    assert resp.location.startswith("/admin_login")


def test_admin_area_with_token(client):
    login_admin(client)
    resp = client.get("/listar_usuarios")
    assert resp.status_code == 200
    assert client.last_template == "admin_usuarios.html"


def test_admin_list_does_not_expose_encoding(client):
    cadastrar(client, nome="Maria Silva")
    login_admin(client)
    client.get("/listar_usuarios")
    usuarios = client.last_context["usuarios"]
    assert len(usuarios) == 1
    assert "encoding_rosto" not in usuarios[0].keys()
    assert usuarios[0]["nome"] == "Maria Silva"


def test_remover_usuario_success(client):
    cadastrar(client, nome="Maria Silva")
    login_admin(client)
    resp = client.post("/remover_usuario/1")
    assert resp.status_code == 302
    assert resp.location == "/listar_usuarios"
    assert any("removido com sucesso" in m for m in client.flashed_messages())
    assert contar_usuarios() == 0


def test_remover_usuario_nonexistent(client):
    login_admin(client)
    resp = client.post("/remover_usuario/999")
    assert any("não encontrado" in m for m in client.flashed_messages())
    assert contar_usuarios() == 0
    assert any(
        row["detalhes"].startswith("Tentativa de remover usuário inexistente")
        for row in listar_logs()
    )


def test_visualizar_logs_pagination_invalid(client):
    login_admin(client)
    resp = client.get("/visualizar_logs?pagina=abc")
    assert resp.status_code == 200
    assert client.last_context["pagina"] == 1
    assert client.last_context["total_paginas"] == 1


def test_dashboard_without_session(client):
    resp = client.get("/dashboard")
    assert resp.status_code == 302
    assert resp.location == "/acesso"


def test_dashboard_with_session(client):
    cadastrar(client, nome="Maria Silva")
    client.post(
        "/acesso",
        data={"foto": (io.BytesIO(make_image_bytes(color="blue")), "foto.png")},
    )
    resp = client.get("/dashboard")
    assert resp.status_code == 200
    assert client.last_template == "dashboard.html"
    assert client.last_context["nome_usuario"] == "Maria Silva"


def test_sair_clears_session(client):
    cadastrar(client, nome="Maria Silva")
    client.post(
        "/acesso",
        data={"foto": (io.BytesIO(make_image_bytes(color="blue")), "foto.png")},
    )
    assert "user_id" in client.session
    resp = client.get("/sair")
    assert resp.status_code == 302
    assert resp.location == "/acesso"
    assert "user_id" not in client.session
    assert "jwt_token" not in client.session


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------
def _read_templates():
    return {
        name: open(os.path.join(TEMPLATES_DIR, name), encoding="utf-8").read()
        for name in sorted(os.listdir(TEMPLATES_DIR))
        if name.endswith(".html")
    }


def test_templates_delimiters_balanced():
    for name, content in _read_templates().items():
        assert content.count("{%") == content.count("%}"), name
        assert content.count("{{") == content.count("}}"), name
        abertos = len(re.findall(r"{%\s*(for|if|with|block)\b", content))
        fechados = len(re.findall(r"{%\s*end(for|if|with|block)\b", content))
        assert abertos == fechados, f"{name}: blocos abertos {abertos} != fechados {fechados}"


def test_templates_url_for_endpoints_exist(client):
    endpoints = {name for _r, _m, _f, name in client.app.routes} | {"static"}
    for name, content in _read_templates().items():
        for endpoint in re.findall(r"url_for\(\s*['\"]([^'\"]+)['\"]", content):
            assert endpoint in endpoints, f"{name}: endpoint '{endpoint}' não existe"
