"""Re-testes das correções pós-revisão — 49 checagens (§9.2 do
AUDIT-FIX-REPORT.md).

Cobre F1 (vazamento de upload em imagem inválida), F2 (bypass de open
redirect), F3 (``next`` relativo), F4/F11 (hash vazio fail-closed +
log), F5 (README marca segredos como recomendados), F6 (ProxyFix
opcional), F7 (higiene de sessão), F8 (hash dummy anti-enumeração),
F9 (bomba de descompressão), F10 (handler 413 sem referrer) e F12
(revogação de JWT no logout — blocklist por ``jti``).
"""

import io
import os
import time
import urllib.parse

import pytest

import app as app_module
import models
import routes as routes_module
import utils as utils_module
from conftest import (
    ADMIN_PASSWORD,
    ADMIN_PASSWORD_HASH,
    ADMIN_USERNAME,
    REPO_ROOT,
    ProxyFix,
    _FailingSaveFile,
    cadastrar,
    contar_logs,
    contar_usuarios,
    fotos_vazias,
    listar_logs,
    login_admin,
    make_image_bytes,
    make_invalid_image_bytes,
)
import werkzeug.security as werkzeug_security


# ---------------------------------------------------------------------------
# F1 — upload não pode vazar em imagem inválida
# ---------------------------------------------------------------------------
def test_f1_salvar_upload_invalid_image_deletes_file(client, fotos_dir):
    from conftest import _FileStorage

    foto = _FileStorage(io.BytesIO(make_invalid_image_bytes()), "foto.jpg")
    with pytest.raises(ValueError, match="não é uma imagem válida"):
        routes_module._salvar_upload_temporario(foto, fotos_dir)
    assert fotos_vazias()


def test_f1_invalid_image_via_cadastro(client):
    login_admin(client)
    resp = client.post(
        "/cadastro",
        data={"nome": "Maria Silva", "foto": (io.BytesIO(make_invalid_image_bytes()), "foto.jpg"),
              "consentimento": "aceito"},
    )
    assert resp.status_code == 302
    assert any("não é uma imagem válida" in m for m in client.flashed_messages())
    assert contar_usuarios() == 0
    assert fotos_vazias()


def test_f1_invalid_image_via_acesso(client):
    resp = client.post(
        "/acesso",
        data={"foto": (io.BytesIO(make_invalid_image_bytes()), "foto.jpg")},
    )
    assert any("não é uma imagem válida" in m for m in client.flashed_messages())
    assert fotos_vazias()


def test_f1_success_path_still_deletes_temp(client):
    resp = cadastrar(client, nome="Maria Silva")
    assert any("cadastrado com sucesso" in m for m in client.flashed_messages())
    assert contar_usuarios() == 1
    assert fotos_vazias()


def test_f1_acesso_success_deletes_and_authenticates(client):
    cadastrar(client, nome="Maria Silva")
    resp = client.post(
        "/acesso",
        data={"foto": (io.BytesIO(make_image_bytes(color="blue")), "foto.png")},
    )
    assert resp.location == "/dashboard"
    assert client.session.get("user_id") == 1
    assert fotos_vazias()


def test_f1_no_file_selected(client):
    login_admin(client)
    resp = client.post("/cadastro", data={"nome": "Maria Silva", "consentimento": "aceito"})
    assert any("Nenhuma foto selecionada" in m for m in client.flashed_messages())
    assert contar_usuarios() == 0
    assert fotos_vazias()


def test_f1_partial_save_failure_deletes_file(client):
    login_admin(client)
    resp = client.post(
        "/cadastro",
        data={"nome": "Maria Silva", "foto": _FailingSaveFile("foto.jpg"),
              "consentimento": "aceito"},
    )
    assert any("Erro durante o processamento" in m for m in client.flashed_messages())
    assert contar_usuarios() == 0
    assert fotos_vazias()


# ---------------------------------------------------------------------------
# F2 — open redirect: rejeitados e aceitos
# ---------------------------------------------------------------------------
REJEITADOS = [
    "///evil.com",
    "/\\evil.com",
    "/\\/evil.com",
    "//evil.com",
    "https://evil.com",
    "http://evil.com/x",
    "javascript:alert(1)",
    "\\\\evil.com",
    "/%2Fevil.com",
]

ACEITOS = [
    # (entrada, esperado): o destino do redirect vem da allowlist de
    # rotas — a query string é descartada por desenho (o login_required
    # nunca gera ``next`` com query, usa request.path).
    ("/listar_usuarios", "/listar_usuarios"),
    ("/visualizar_logs", "/visualizar_logs"),
    ("/dashboard", "/dashboard"),
    ("/visualizar_logs?pagina=2", "/visualizar_logs"),
]


@pytest.mark.parametrize("destino", REJEITADOS)
def test_f2_rejected_redirects_fall_back(client, destino):
    resp = client.post(
        f"/admin_login?next={destino}",
        data={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
    )
    assert resp.location == "/listar_usuarios", destino


@pytest.mark.parametrize("destino,esperado", ACEITOS)
def test_f2_accepted_redirects_follow_next(client, destino, esperado):
    resp = client.post(
        f"/admin_login?next={destino}",
        data={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
    )
    assert resp.location == esperado, destino


def test_f2_helper_rejects_empty():
    assert routes_module._redirecionamento_interno_seguro("") is False


def test_f2_helper_accepts_root():
    assert routes_module._redirecionamento_interno_seguro("/") is True


def test_f2_helper_accepts_internal_path():
    assert routes_module._redirecionamento_interno_seguro("/listar_usuarios") is True


# ---------------------------------------------------------------------------
# F3 — ``next`` relativo no login_required
# ---------------------------------------------------------------------------
def test_f3_protected_redirect_uses_relative_next(client):
    resp = client.get("/listar_usuarios")
    assert resp.status_code == 302
    parsed = urllib.parse.urlsplit(resp.location)
    assert parsed.path == "/admin_login"
    nxt = urllib.parse.parse_qs(parsed.query)["next"][0]
    assert nxt == "/listar_usuarios"  # relativo, nunca URL absoluta


def test_f3_login_with_next_redirects(client):
    resp = client.post(
        "/admin_login?next=/listar_usuarios",
        data={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
    )
    assert resp.location == "/listar_usuarios"


def test_f3_next_for_logs(client):
    resp = client.get("/visualizar_logs")
    nxt = urllib.parse.parse_qs(urllib.parse.urlsplit(resp.location).query)["next"][0]
    assert nxt == "/visualizar_logs"
    resp = client.post(
        "/admin_login?next=/visualizar_logs",
        data={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
    )
    assert resp.location == "/visualizar_logs"


# ---------------------------------------------------------------------------
# F4 / F11 — hash vazio é fail-closed (e registrado em log)
# ---------------------------------------------------------------------------
def test_f4_empty_hash_fail_closed(client, monkeypatch):
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", "")
    resp = login_admin(client)
    assert resp.status_code == 200  # sem 500
    assert any("não configurado" in m for m in client.flashed_messages())
    assert "jwt_token" not in client.session
    assert any(
        "Login admin não configurado" in row["detalhes"] for row in listar_logs()
    )


def test_f4_unset_hash_fail_closed(client, monkeypatch):
    monkeypatch.delenv("ADMIN_PASSWORD_HASH")
    resp = login_admin(client)
    assert resp.status_code == 200
    assert any("não configurado" in m for m in client.flashed_messages())
    assert "jwt_token" not in client.session


def test_f4_empty_hash_never_reaches_werkzeug(client, monkeypatch):
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", "")
    werkzeug_security._calls.clear()
    login_admin(client)
    assert werkzeug_security._calls == []


def test_f4_login_works_after_hash_restored(client, monkeypatch):
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", "")
    login_admin(client)
    assert "jwt_token" not in client.session
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", ADMIN_PASSWORD_HASH)
    resp = login_admin(client)
    assert resp.location == "/listar_usuarios"
    assert "jwt_token" in client.session


# ---------------------------------------------------------------------------
# F5 — README marca SECRET_KEY/JWT_SECRET_KEY como recomendadas
# ---------------------------------------------------------------------------
def test_f5_readme_marks_secrets_recommended():
    readme = open(os.path.join(REPO_ROOT, "README.md"), encoding="utf-8").read()
    assert "Recomendada" in readme
    assert "SECRET_KEY" in readme and "JWT_SECRET_KEY" in readme
    assert "efêmer" in readme  # sem elas, sessões/JWTs são efêmeros


# ---------------------------------------------------------------------------
# F6 — ProxyFix opcional, gated por TRUSTED_PROXIES
# ---------------------------------------------------------------------------
def test_f6_no_proxyfix_by_default(client):
    assert not isinstance(client.app.wsgi_app, ProxyFix)


def test_f6_proxyfix_applied_with_env(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXIES", "1")
    app = app_module.create_app()
    assert isinstance(app.wsgi_app, ProxyFix)
    assert app.wsgi_app.x_for == 1


def test_f6_trusted_proxies_zero_no_proxyfix(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXIES", "0")
    app = app_module.create_app()
    assert not isinstance(app.wsgi_app, ProxyFix)


# ---------------------------------------------------------------------------
# F7 — higiene de sessão
# ---------------------------------------------------------------------------
def test_f7_login_clears_previous_session(client):
    cadastrar(client, nome="Maria Silva")
    client.post(
        "/acesso",
        data={"foto": (io.BytesIO(make_image_bytes(color="blue")), "foto.png")},
    )
    assert client.session.get("user_id") == 1
    login_admin(client)
    assert "jwt_token" in client.session
    assert "user_id" not in client.session
    assert "user_nome" not in client.session


def test_f7_sair_clears_admin_token(client):
    login_admin(client)
    assert "jwt_token" in client.session
    client.get("/sair")
    assert "jwt_token" not in client.session
    assert "is_admin" not in client.session
    assert "user_id" not in client.session


def test_f7_acesso_success_clears_admin_token(client):
    login_admin(client)
    assert "jwt_token" in client.session
    cadastrar(client, nome="Maria Silva")
    client.post(
        "/acesso",
        data={"foto": (io.BytesIO(make_image_bytes(color="blue")), "foto.png")},
    )
    assert client.session.get("user_id") == 1
    assert "jwt_token" not in client.session
    assert "is_admin" not in client.session


def test_f7_dashboard_requires_user_session_not_admin_jwt(client):
    login_admin(client)
    resp = client.get("/dashboard")
    assert resp.status_code == 302
    assert resp.location == "/acesso"


# ---------------------------------------------------------------------------
# F8 — usuário errado ainda verifica o hash (dummy), sem revelar existência
# ---------------------------------------------------------------------------
def test_f8_unknown_user_still_checks_hash_once(client):
    werkzeug_security._calls.clear()
    resp = login_admin(client, username="inexistente")
    assert any("Credenciais inválidas" in m for m in client.flashed_messages())
    assert len(werkzeug_security._calls) == 1
    assert "jwt_token" not in client.session


def test_f8_correct_login_still_works(client):
    werkzeug_security._calls.clear()
    resp = login_admin(client)
    assert resp.location == "/listar_usuarios"
    assert len(werkzeug_security._calls) == 1


def test_f8_wrong_user_counts_as_failure(client):
    login_admin(client, username="inexistente")
    registro = routes_module._tentativas_login.get("127.0.0.1")
    assert registro is not None
    assert registro["falhas"] == 1


# ---------------------------------------------------------------------------
# F9 — bomba de descompressão
# ---------------------------------------------------------------------------
def test_f9_max_pixels_constant():
    from PIL import Image

    assert utils_module.MAX_IMAGE_PIXELS == 50_000_000
    assert Image.MAX_IMAGE_PIXELS == 50_000_000


@pytest.mark.filterwarnings("ignore::PIL.Image.DecompressionBombWarning")
def test_f9_oversized_image_rejected(tmp_path):
    caminho = tmp_path / "gigante.png"
    caminho.write_bytes(make_image_bytes(width=8000, height=7000))
    with pytest.raises(ValueError, match="muito grande|não é uma imagem válida"):
        utils_module.validar_imagem(str(caminho))


def test_f9_normal_image_valid(tmp_path):
    caminho = tmp_path / "normal.png"
    caminho.write_bytes(make_image_bytes(width=400, height=200))
    utils_module.validar_imagem(str(caminho))  # não levanta


# ---------------------------------------------------------------------------
# F10 — handler 413 sem referrer
# ---------------------------------------------------------------------------
def test_f10_no_referrer_in_code():
    for arquivo in ("app.py", "routes.py"):
        fonte = open(os.path.join(REPO_ROOT, arquivo), encoding="utf-8").read()
        assert "referrer" not in fonte, arquivo


def test_f10_413_handler_redirects_to_acesso(client):
    resp = client.invoke_error_handler(413)
    assert resp.status_code == 302
    assert resp.location == "/acesso"
    assert any("muito grande" in m for m in client.flashed_messages())


# ---------------------------------------------------------------------------
# F12 — revogação de JWT no logout (blocklist por jti)
# ---------------------------------------------------------------------------
def test_f12_token_tem_jti_unico_por_login(client):
    login_admin(client)
    token_1 = client.session["jwt_token"]
    assert token_1
    login_admin(client)
    token_2 = client.session["jwt_token"]
    assert token_2
    assert token_2 != token_1


def test_f12_logout_revoga_token(client):
    login_admin(client)
    token = client.session["jwt_token"]
    resp = client.get("/admin_logout")
    assert resp.status_code == 302
    # O mesmo token, reinjetado na sessão, não entra mais.
    client.session["jwt_token"] = token
    client.session["is_admin"] = True
    resp = client.get("/listar_usuarios")
    assert resp.status_code == 302
    assert resp.location == "/admin_login"
    # Um login novo (novo jti) funciona normalmente.
    login_admin(client)
    resp = client.get("/listar_usuarios")
    assert resp.status_code == 200


def test_f12_sair_revoga_token_admin(client):
    login_admin(client)
    token = client.session["jwt_token"]
    client.get("/sair")
    client.session["jwt_token"] = token
    client.session["is_admin"] = True
    resp = client.get("/listar_usuarios")
    assert resp.status_code == 302
    assert resp.location == "/admin_login"


def test_f12_blocklist_unitaria(client):
    assert models.token_revogado("jti-inexistente") is False
    models.revogar_token("jti-teste", time.time() + 600)
    assert models.token_revogado("jti-teste") is True
    assert models.purgar_tokens_expirados() == 0
    models.revogar_token("jti-expirado", time.time() - 10)
    assert models.token_revogado("jti-expirado") is False
    assert models.purgar_tokens_expirados() == 1
    assert models.token_revogado("jti-teste") is True
