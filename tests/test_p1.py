"""Testes do P1 (2026-12-06): health-check, CSP/Talisman, Limiter com
backend SQLite, MFA TOTP do admin, logs estruturados e retenção de logs.

Usam os mesmos stubs do conftest (Flask, flask_talisman, flask_limiter,
pyotp e limits são stubs; o ``limiter_storage.py`` e o ``models.py`` são
os módulos REAIS — o SQLite é stdlib).
"""

import json
import logging
import time
from urllib.parse import urlparse

import pytest

import models
import pyotp
from conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login_admin


# ---------------------------------------------------------------------------
# Health-check
# ---------------------------------------------------------------------------
def test_health_ok_sem_login(client):
    resposta = client.get("/health")
    assert resposta.status_code == 200
    assert json.loads(resposta.data) == {"status": "ok"}
    assert "application/json" in resposta.headers["Content-Type"]


# ---------------------------------------------------------------------------
# CSP / Flask-Talisman (configuração registrada no app pelo stub)
# ---------------------------------------------------------------------------
def test_talisman_config_csp(client):
    csp = client.app.talisman_config["content_security_policy"]
    assert csp["default-src"] == "'self'"
    assert csp["frame-ancestors"] == "'none'"
    assert csp["script-src"] == "'self'"
    assert "'unsafe-inline'" in csp["style-src"]  # templates usam style=""
    # Fontes: nenhuma origem externa (auditoria integral 13/12, A7 —
    # Google Fonts removido: CSS dinâmico não aceita SRI). Comparação
    # por igualdade (não substring): o CodeQL sinaliza ``in`` sobre URL
    # como sanitização incompleta (py/incomplete-url-substring-sanitization).
    assert all(not src.startswith("https://") for src in csp["style-src"])
    assert csp["font-src"] == "'self'" 
    assert client.app.talisman_config["force_https"] is False  # dev local


def test_sem_handler_inline_nos_templates():
    # ESP-04 18/12: handler inline (onsubmit etc.) é bloqueado pela CSP
    # script-src 'self' — a confirmação de remoção usa data-confirm +
    # addEventListener em static/js/script.js.
    import re
    from pathlib import Path

    raiz = Path(__file__).resolve().parent.parent
    padrao = re.compile(r"\son(click|submit|change|input|load|error)\s*=")
    for template in sorted((raiz / "templates").glob("*.html")):
        assert not padrao.search(template.read_text(encoding="utf-8")), template.name
    admin = (raiz / "templates" / "admin_usuarios.html").read_text(encoding="utf-8")
    assert 'data-confirm="Tem certeza?"' in admin
    script = (raiz / "static" / "js" / "script.js").read_text(encoding="utf-8")
    assert "form[data-confirm]" in script
    assert "stopImmediatePropagation" in script


def test_after_request_hook_registrado(client):
    assert len(client.app.after_request_funcs) == 1
    assert client.get("/health").status_code == 200


# ---------------------------------------------------------------------------
# Flask-Limiter (configuração registrada no app pelo stub)
# ---------------------------------------------------------------------------
def test_limiter_backend_persistente_sqlite(client):
    limiter = client.app.limiter
    assert limiter.strategy == "fixed-window"
    assert limiter.default_limits == ["200 per day", "50 per hour"]
    uri = client.app.config["RATELIMIT_STORAGE_URI"]
    # Parse de URL de verdade (não substring): o esquema tem que ser
    # sqlite e o caminho tem que terminar no arquivo do limiter.
    parsed = urlparse(uri)
    assert parsed.scheme == "sqlite"
    assert parsed.path.endswith("limiter.db")
    assert "srf-test-" in parsed.path  # arquivo temporário dos testes, não o repo


def test_limiter_limites_por_rota(client):
    valores = sorted(valor for valor, _kw in client.app.limiter.limits)
    assert valores == sorted(
        ["20 per minute", "20 per minute", "5 per minute", "5 per minute",
         "30 per minute"]
    )


# ---------------------------------------------------------------------------
# Logs estruturados (JSON)
# ---------------------------------------------------------------------------
def test_logs_estruturados_sao_json():
    import app as app_module

    formatador = app_module._FormatadorJson()
    registro = logging.LogRecord(
        "app", logging.INFO, __file__, 1, "requisicao", None, None
    )
    registro.metodo = "GET"
    registro.caminho = "/health"
    registro.status = 200
    registro.duracao_ms = 1.5
    payload = json.loads(formatador.format(registro))
    assert payload["nivel"] == "INFO"
    assert payload["mensagem"] == "requisicao"
    assert payload["metodo"] == "GET"
    assert payload["caminho"] == "/health"
    assert payload["status"] == 200
    assert payload["duracao_ms"] == 1.5
    assert "timestamp" in payload


# ---------------------------------------------------------------------------
# MFA TOTP do admin
# ---------------------------------------------------------------------------
def test_login_sem_mfa_vai_direto_ao_painel(client):
    resposta = login_admin(client)
    assert resposta.status_code == 302
    assert resposta.location == "/listar_usuarios"
    assert client.session.get("jwt_token")
    assert client.session.get("is_admin") is True


def test_mfa_fluxo_completo(client, monkeypatch):
    segredo = pyotp.random_base32()
    monkeypatch.setenv("ADMIN_TOTP_SECRET", segredo)

    resposta = login_admin(client)
    assert resposta.status_code == 302
    assert resposta.location == "/admin_mfa"
    assert client.session.get("mfa_pendente") is True
    assert client.session.get("mfa_token")
    assert not client.session.get("jwt_token")  # JWT só vale após o código

    # Sem o código, o painel continua fechado.
    resposta = client.get("/listar_usuarios")
    assert resposta.status_code == 302
    assert resposta.location.startswith("/admin_login")

    resposta = client.get("/admin_mfa")
    assert resposta.status_code == 200
    assert client.last_template == "admin_mfa.html"

    # Código errado: continua pendente.
    resposta = client.post("/admin_mfa", data={"codigo": "000000"})
    assert "Código inválido ou expirado." in client.flashed_messages()
    assert client.session.get("mfa_pendente") is True

    # Código certo: JWT passa a valer e o painel abre.
    codigo = pyotp.TOTP(segredo).now()
    resposta = client.post("/admin_mfa", data={"codigo": codigo})
    assert resposta.status_code == 302
    assert resposta.location == "/listar_usuarios"
    assert client.session.get("jwt_token")
    assert client.session.get("is_admin") is True
    assert not client.session.get("mfa_pendente")

    assert client.get("/listar_usuarios").status_code == 200


def test_mfa_sem_login_redireciona(client):
    resposta = client.get("/admin_mfa")
    assert resposta.status_code == 302
    assert resposta.location == "/admin_login"


def test_mfa_codigo_antigo_rejeitado(client, monkeypatch):
    segredo = pyotp.random_base32()
    monkeypatch.setenv("ADMIN_TOTP_SECRET", segredo)
    login_admin(client)
    assert client.session.get("mfa_pendente") is True

    # Código de 5 minutos atrás (fora da janela de ±1 passo de 30 s).
    codigo_antigo = pyotp.TOTP(segredo)._code(time.time() - 300)
    resposta = client.post("/admin_mfa", data={"codigo": codigo_antigo})
    assert "Código inválido ou expirado." in client.flashed_messages()
    assert client.session.get("mfa_pendente") is True


def test_mfa_segredo_invalido_nao_da_500(client, monkeypatch):
    monkeypatch.setenv("ADMIN_TOTP_SECRET", "!!!nao-e-base32!!!")
    login_admin(client)
    assert client.session.get("mfa_pendente") is True
    resposta = client.post("/admin_mfa", data={"codigo": "123456"})
    assert resposta.status_code == 200  # re-renderiza o form, sem 500
    assert "Código inválido ou expirado." in client.flashed_messages()


# ---------------------------------------------------------------------------
# Retenção de logs (LGPD) — models.purgar_logs_antigos (real)
# ---------------------------------------------------------------------------
def test_retencao_logs_remove_so_os_antigos(client):
    with models.get_db_connection() as conn:
        conn.execute(
            "INSERT INTO logs_acesso (data_hora, tipo_operacao, status, detalhes)"
            " VALUES (datetime('now', '-200 days'), 'ACESSO', 'SUCESSO', 'antigo')"
        )
        conn.execute(
            "INSERT INTO logs_acesso (data_hora, tipo_operacao, status, detalhes)"
            " VALUES (datetime('now'), 'ACESSO', 'SUCESSO', 'recente')"
        )
        conn.commit()
    removidos = models.purgar_logs_antigos()
    assert removidos == 1
    with models.get_db_connection() as conn:
        restantes = conn.execute(
            "SELECT detalhes FROM logs_acesso"
        ).fetchall()
    assert [linha["detalhes"] for linha in restantes] == ["recente"]


# ---------------------------------------------------------------------------
# Backend SQLite do Limiter (módulo real, com arquivo temporário)
# ---------------------------------------------------------------------------
def test_sqlite_storage_persiste_entre_instancias(tmp_path):
    from limiter_storage import SQLiteStorage

    uri = "sqlite://" + str(tmp_path / "limiter.db")
    armazenamento = SQLiteStorage(uri)
    assert armazenamento.check() is True
    assert armazenamento.incr("ip:1:/admin_login", 60) == 1
    assert armazenamento.incr("ip:1:/admin_login", 60) == 2
    assert armazenamento.get("ip:1:/admin_login") == 2
    assert armazenamento.get_expiry("ip:1:/admin_login") > time.time()

    # Nova instância, mesmo arquivo: o contador sobreviveu ao "reinício".
    outro = SQLiteStorage(uri)
    assert outro.get("ip:1:/admin_login") == 2
    outro.clear("ip:1:/admin_login")
    assert outro.get("ip:1:/admin_login") == 0

    assert armazenamento.incr("outra-chave", 60) == 1
    assert armazenamento.reset() == 1
    assert armazenamento.get("outra-chave") == 0


def test_sqlite_storage_janela_expirada_recomeca(tmp_path):
    from limiter_storage import SQLiteStorage

    armazenamento = SQLiteStorage("sqlite://" + str(tmp_path / "lim.db"))
    assert armazenamento.incr("curta", 0) == 1  # expiração imediata
    assert armazenamento.get("curta") == 0
    assert armazenamento.incr("curta", 60) == 1  # janela nova


def test_sqlite_storage_uri_invalida_rejeitada():
    from limiter_storage import SQLiteStorage

    with pytest.raises(ValueError):
        SQLiteStorage("redis://localhost:6379")
    with pytest.raises(ValueError):
        SQLiteStorage(None)


# ---------------------------------------------------------------------------
# Templates / assets (P1 — a11y, tokens.css, Lucide, Pico.css)
# ---------------------------------------------------------------------------
def _ler_template(nome):
    import os

    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(raiz, "templates", nome), encoding="utf-8") as fh:
        return fh.read()


def _ler_static(caminho):
    import os

    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(raiz, "static", caminho), "rb") as fh:
        return fh.read()


def test_tokens_css_identidade_propria_sem_paleta_armadaine():
    # A92 (auditoria quintupla 17/12/2026): tokens proprios deste
    # sistema, consumidos pelo style.css, sem a paleta da Armadaine
    # (antes o arquivo era byte-identico ao do meu-portfolio e
    # carregava navy/teal/ambar de outro projeto).
    tokens = _ler_static("css/tokens.css").decode("utf-8").lower()
    for proibida in ("#0a1628", "#00d4b8", "#ffb020"):
        assert proibida not in tokens
    assert tokens.count("--srf-") >= 20
    assert "--srf-font-body" in tokens
    style = _ler_static("css/style.css").decode("utf-8")
    assert "var(--srf-primary)" in style
    assert "var(--srf-acesso-gradient)" in style


def test_pico_css_vendido_localmente():
    conteudo = _ler_static("css/pico.min.css")
    assert len(conteudo) == 71040
    assert conteudo.startswith(b"@charset")
    assert b"Pico CSS" in conteudo[:500]
    assert b"v2.1.1" in conteudo[:500]


def test_templates_admin_usam_pico_local():
    for nome in ("admin_login.html", "admin_usuarios.html", "logs.html", "admin_mfa.html"):
        html = _ler_template(nome)
        assert "css/pico.min.css" in html, nome
        assert "cdn" not in html.lower(), nome  # nada de CDN externo


def test_base_e_templates_usam_tokens():
    assert "css/tokens.css" in _ler_template("base.html")
    assert "css/tokens.css" in _ler_template("cadastro.html")
    assert "css/tokens.css" in _ler_template("admin_login.html")


def test_a11y_autocomplete_e_rotulos():
    cadastro = _ler_template("cadastro.html")
    assert 'autocomplete="name"' in cadastro
    assert 'aria-describedby="foto-ajuda"' in cadastro
    login = _ler_template("admin_login.html")
    assert 'autocomplete="username"' in login
    assert 'autocomplete="current-password"' in login
    mfa = _ler_template("admin_mfa.html")
    assert 'autocomplete="one-time-code"' in mfa
    assert 'inputmode="numeric"' in mfa


def test_a11y_tabelas_caption_e_scope():
    usuarios = _ler_template("admin_usuarios.html")
    assert "<caption>" in usuarios
    assert usuarios.count('scope="col"') == 4
    assert 'aria-label="Remover usuário' in usuarios
    logs = _ler_template("logs.html")
    assert "<caption>" in logs
    assert logs.count('scope="col"') == 5
    assert 'aria-label="Página anterior de registros"' in logs
    assert 'aria-label="Próxima página de registros"' in logs


def test_a11y_landmarks_e_mensagens():
    base = _ler_template("base.html")
    assert '<main id="conteudo">' in base
    assert 'class="skip-link"' in base
    for nome in ("acesso.html", "cadastro.html", "admin_login.html", "dashboard.html"):
        html = _ler_template(nome)
        assert 'role="alert"' in html, nome
        assert 'aria-live="polite"' in html, nome


def test_lucide_svg_inline_nos_templates():
    acesso = _ler_template("acesso.html")
    assert "M8 14s1.5 2 4 2 4-2 4-2" in acesso  # scan-face
    assert "M13.997 4a2 2 0 0 1 1.76 1.05" in acesso  # camera
    assert "M12 3v12" in acesso  # upload
    cadastro = _ler_template("cadastro.html")
    assert "M16 21v-2a4 4 0 0 0-4-4H6" in cadastro  # user-plus
    assert "M20 6 9 17l-5-5" in cadastro  # check
    assert "M20 13c0 5-3.5 7.5-7.66 8.95" in _ler_template("admin_login.html")  # shield-check
    assert "M16 3.128a4 4 0 0 1 0 7.744" in _ler_template("admin_usuarios.html")  # users
    assert "M10 11v6" in _ler_template("admin_usuarios.html")  # trash
    assert "M8 21h12a2 2 0 0 0 2-2v-1" in _ler_template("logs.html")  # scroll-text
    assert "M2.586 17.414A2 2 0 0 0 2 18.828" in _ler_template("admin_mfa.html")  # key-round


def test_style_css_tem_regras_lucide_e_skip_link():
    css = _ler_static("css/style.css").decode("utf-8")
    assert ".file-label svg.lucide" in css
    assert ".skip-link" in css
    assert ".skip-link:focus" in css


# ---------------------------------------------------------------------------
# Dockerfile / CI (P1 — Trivy + SBOM)
# ---------------------------------------------------------------------------
def _ler_repo(caminho, binario=False):
    import os

    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    modo = "rb" if binario else "r"
    with open(os.path.join(raiz, caminho), modo, encoding=None if binario else "utf-8") as fh:
        return fh.read()


def test_dockerfile_multistage_nao_root():
    import os

    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    dockerfile = _ler_repo("Dockerfile")
    assert "AS builder" in dockerfile
    assert "USER facial" in dockerfile
    assert "USER root" not in dockerfile
    assert "gunicorn" in dockerfile
    assert "HEALTHCHECK" in dockerfile and "/health" in dockerfile
    assert "cmake" in dockerfile.lower()  # build do dlib
    # O build do dlib QUEBRA com o cmake 4.x do PyPI (pybind11 antigo,
    # cmake_minimum_required < 3.5): o Dockerfile precisa usar o cmake
    # do apt via --no-build-isolation (CI run 47642707207, 2026-12-06).
    assert "--no-build-isolation" in dockerfile
    assert os.path.exists(os.path.join(raiz, ".dockerignore"))
    dockerignore = _ler_repo(".dockerignore")
    assert ".env" in dockerignore
    assert "instance/" in dockerignore


def test_ci_tem_trivy_e_sbom():
    ci = _ler_repo(".github/workflows/ci.yml")
    assert "trivy" in ci.lower()
    assert "cyclonedx" in ci
    assert "upload-artifact" in ci
    assert 'exit-code: "1"' in ci
    assert "sbom.cyclonedx.json" in ci


def test_docs_p1_existem_e_cobrem_o_escopo():
    docs = {
        "docs/THREAT-MODEL.md": ["STRIDE", "biometria", "LGPD", "liveness"],
        "docs/privacidade-lgpd.md": ["art. 11", "180", "consentimento", "elimina"],
        "docs/mfa-admin.md": ["TOTP", "ADMIN_TOTP_SECRET", "provisioning_uri"],
        "CONTRIBUTING.md": ["pytest", "bandit", "segredo"],
        "CHANGELOG.md": ["1.1.0", "Flask-Limiter", "Trivy", "SBOM"],
    }
    for caminho, termos in docs.items():
        texto = _ler_repo(caminho)
        assert texto.strip(), f"{caminho} vazio"
        for termo in termos:
            assert termo in texto, f"{caminho} sem {termo!r}"


def test_readme_documenta_p1():
    readme = _ler_repo("README.md")
    for termo in [
        "ADMIN_TOTP_SECRET",
        "RATELIMIT_STORAGE_URI",
        "TALISMAN_FORCE_HTTPS",
        "LOG_LEVEL",
        "Docker",
        "docs/THREAT-MODEL.md",
        "docs/privacidade-lgpd.md",
        "docs/mfa-admin.md",
        "180 dias",
    ]:
        assert termo in readme, f"README sem {termo!r}"


def test_setuptools_pinado_para_pkg_resources():
    req = _ler_repo("requirements.txt")
    # face-recognition-models 0.3.0 importa pkg_resources, removido no
    # setuptools 82: sem o pin, `import face_recognition` falha em venv
    # novo e o app não sobe (validado com smoke real dlib, 2026-12-06).
    # 81.0.0 é a última versão com pkg_resources e vendora jaraco.context
    # 6.1.0 + wheel 0.46.3 (corrige CVE-2026-23949 e CVE-2026-24049).
    assert "setuptools==81.0.0" in req
    # wheel pinado em ==0.48.0 (2026-12-06, era >=0.46.2): o piso 0.46.2
    # é o fix do CVE-2026-24049 e o pin exato existe para o pip-audit
    # do CI auditar uma versão determinada. 0.48.0 >= 0.46.2, piso mantido.
    assert "wheel==0.48.0" in req
    dockerfile = _ler_repo("Dockerfile")
    assert 'setuptools==81.0.0' in dockerfile
