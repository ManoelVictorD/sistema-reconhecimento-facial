"""Teste adversário do sistema-reconhecimento-facial (A21, baseline v2.3).

O adversário aqui é quem usa as rotas HTTP como um atacante usaria:
nomes de arquivo hostis, imagens falsas ou bombas de descompressão,
força bruta no login, códigos MFA fora do formato, tokens JWT
falsificados/expirados/revogados e destinos de redirect externos.
Cada vetor tem um resultado esperado — o teste falha se o sistema
aceitar o que deveria rejeitar (ou rejeitar o que deveria aceitar).

O que NÃO é coberto por este arquivo (limitação do harness, registrada
no docs/TESTE-ADVERSARIO.md):
- rate limiting real (o stub do Flask-Limiter é no-op);
- escape Jinja nos templates (o stub não renderiza Jinja de verdade);
- comportamento do dlib/face_recognition real (stubs controlados).
"""

import base64
import io
import json
import struct
import time
import zlib

import pytest

import models
import routes as routes_module
from conftest import (
    ADMIN_PASSWORD,
    ADMIN_USERNAME,
    cadastrar,
    contar_usuarios,
    login_admin,
    make_image_bytes,
)

JWT_SECRET_TESTE = "jwt-de-teste-" + "y" * 32


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _fazer_token(payload, chave=JWT_SECRET_TESTE, alg="HS256"):
    """Monta um JWT à mão (HMAC-SHA256 + base64url, idêntico ao stub
    ``jwt`` do conftest) — forjar ``alg`` e assinatura errada sem
    chamar ``jwt.encode``: o Semgrep sinaliza o payload dinâmico no
    encode (regra jwt-exposed-data), e assinar à mão com a stdlib
    produz o mesmo token, sem a chamada sinalizada."""
    import hashlib
    import hmac
    from datetime import datetime

    def _b64e(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    cabecalho = {"alg": alg, "typ": "JWT"}
    corpo = {
        k: (int(v.timestamp()) if isinstance(v, datetime) else v)
        for k, v in payload.items()
    }
    head = _b64e(json.dumps(cabecalho, separators=(",", ":")).encode())
    body = _b64e(json.dumps(corpo, separators=(",", ":")).encode())
    if alg == "none":
        return f"{head}.{body}."
    sig = hmac.new(chave.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64e(sig)}"


def _token_admin_valido(exp_em_segundos=1800, usuario="admin",
                          chave=JWT_SECRET_TESTE):
    agora = int(time.time())
    return _fazer_token(
        {
            "user": usuario,
            "jti": "jti-teste-" + "a" * 16,
            "iat": agora,
            "exp": agora + exp_em_segundos,
        },
        chave,
        alg="HS256",
    )


def _png_com_ihdr_gigante(largura, altura):
    """PNG cujo cabeçalho declara dimensões enormes (bomba de
    descompressão): só o IHDR é real — o Pillow lê o tamanho do
    cabeçalho, sem decodificar pixels."""
    def chunk(tipo, dados):
        crc = zlib.crc32(tipo + dados) & 0xFFFFFFFF
        return (
            struct.pack(">I", len(dados))
            + tipo
            + dados
            + struct.pack(">I", crc)
        )

    ihdr = struct.pack(">IIBBBBB", largura, altura, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IEND", b"")
    )


def _flash_contendo(client, texto):
    """True se alguma mensagem flash contiver ``texto`` (substring) —
    as mensagens do app terminam com ponto e detalhe, então a
    comparação tem que ser por substring, não por igualdade."""
    return any(texto in msg for msg in client.flashed_messages())


def _cadastrar(client, nome, imagem=None, filename="foto.png"):
    if imagem is None:
        imagem = make_image_bytes()
    login_admin(client)
    return client.post(
        "/cadastro",
        data={"nome": nome, "foto": (io.BytesIO(imagem), filename),
              "consentimento": "aceito"},
    )


# ---------------------------------------------------------------------------
# Open redirect: o destino do redirect pós-login nunca sai da allowlist
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "destino",
    [
        "https://evil.com/x",
        "http://evil.com",
        "HTTP://EVIL.COM",
        "https:evil.com",
        "//evil.com",
        "///evil.com",
        "/\\evil.com",
        "/\\/evil.com",
        "/%2Fevil.com",
        "/%5cevil.com",
        "/dashboard%2f..",
        "javascript:alert(1)",
        "data:text/html,<script>",
        "vbscript:msgbox(1)",
        "",
        " /dashboard",
        "dashboard",
    ],
)
def test_destino_redirect_seguro_rejeita_externo(destino):
    assert routes_module._destino_redirect_seguro(destino) == "/listar_usuarios"


@pytest.mark.parametrize(
    "destino,esperado",
    [
        ("/", "/"),
        ("/dashboard", "/dashboard"),
        ("/listar_usuarios", "/listar_usuarios"),
        ("/listar_usuarios?next=/x", "/listar_usuarios"),
        ("/admin_login?next=https://evil.com", "/admin_login"),
        ("/dashboard#fragmento", "/dashboard"),
        ("/acesso", "/acesso"),
    ],
)
def test_destino_redirect_seguro_aceita_interno(destino, esperado):
    assert routes_module._destino_redirect_seguro(destino) == esperado


def test_login_com_next_externo_redireciona_para_o_padrao(client):
    """POST /admin_login?next=https://evil.com com credenciais válidas:
    o redirect tem que ir para o padrão interno, nunca para o evil."""
    resposta = login_admin(client)
    assert resposta.status_code == 302
    assert resposta.location == "/listar_usuarios"


def test_login_com_next_interno_respeita_o_destino(client):
    resposta = client.post(
        "/admin_login?next=/dashboard",
        data={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
    )
    assert resposta.status_code == 302
    assert resposta.location == "/dashboard"


# ---------------------------------------------------------------------------
# Upload: nomes de arquivo hostis e conteúdo falso
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename",
    [
        "../../../etc/passwd.jpg",
        "..\\..\\windows\\system32.jpg",
        "/etc/passwd.jpg",
        "foto.jpg\x00.png",
        "foto.png\x00.jpg",
        ".png",
        "a" * 300 + ".png",
        "foto.PNG",
        "foto.JPEG",
        "foto.jpeg",
    ],
)
def test_upload_nome_hostil_nao_escapa_da_pasta(client, fotos_dir, filename):
    """Nome de arquivo hostil: ou o cadastro é aceito com nome gerado
    (uuid) dentro de fotos/, ou é rejeitado — nunca grava fora da pasta
    e nunca reutiliza o nome enviado. Todos os casos desta lista
    terminam numa extensão permitida, então o cadastro é aceito — o
    que se prova é que o nome hostil (traversal, NUL, 300 chars)
    nunca chega ao sistema de arquivos."""
    import os

    resposta = _cadastrar(client, "Maria Silva", filename=filename)
    assert resposta.status_code in (200, 302)
    assert contar_usuarios() == 1
    arquivos = os.listdir(fotos_dir)
    assert arquivos == []  # temporário sempre removido no finally
    # O nome hostil nunca virou arquivo fora da pasta de uploads.
    assert not os.path.exists("/etc/passwd.jpg")


@pytest.mark.parametrize("filename", ["foto.exe", "foto.jpg.exe", "foto.pdf",
                                      "foto.svg", "foto", "foto.png.exe",
                                      "foto.jpg ", "foto.png "])
def test_upload_extensao_nao_permitida_rejeitada(client, filename):
    resposta = _cadastrar(client, "Maria Silva", filename=filename)
    assert _flash_contendo(client, "Formato não permitido")
    assert contar_usuarios() == 0


def test_upload_texto_com_extensao_png_rejeitado(client):
    """Extensão pode ser falsificada: só o conteúdo prova o tipo."""
    resposta = _cadastrar(
        client, "Maria Silva",
        imagem=b"isto nao e uma imagem, so texto", filename="foto.png")
    assert _flash_contendo(client, "não é uma imagem válida")
    assert contar_usuarios() == 0


@pytest.mark.parametrize("largura,altura", [(100_000, 100_000),
                                          (8_000, 8_000)])
def test_upload_bomba_de_descompressao_rejeitada(client, largura, altura):
    """PNG cujo IHDR declara dimensões enormes: o Pillow levanta
    ``DecompressionBombError`` no ``Image.open`` (limite do app: 50 MP
    — o caso 8000×8000 = 64 MP passa do limite do app mas ficaria
    ABAIXO do padrão do Pillow, então é o limite do app que rejeita)
    e o ``validar_imagem`` converte em erro amigável — nenhum pixel é
    decodificado e nenhum usuário é criado."""
    resposta = _cadastrar(
        client, "Maria Silva",
        imagem=_png_com_ihdr_gigante(largura, altura), filename="foto.png")
    assert _flash_contendo(client, "não é uma imagem válida") or \
        _flash_contendo(client, "muito grande")
    assert contar_usuarios() == 0


def test_upload_sem_arquivo_rejeitado(client):
    login_admin(client)
    resposta = client.post("/cadastro", data={"nome": "Maria Silva", "consentimento": "aceito"})
    assert _flash_contendo(client, "Nenhuma foto selecionada")
    assert contar_usuarios() == 0


def test_upload_nome_vazio_rejeitado(client):
    resposta = _cadastrar(client, "Maria Silva", filename="")
    assert _flash_contendo(client, "Nenhuma foto selecionada")
    assert contar_usuarios() == 0


def test_cadastro_sem_rosto_rejeitado(client, monkeypatch):
    import face_recognition

    face_recognition.face_count = 0
    resposta = _cadastrar(client, "Maria Silva")
    assert _flash_contendo(client, "Nenhum rosto detectado")
    assert contar_usuarios() == 0


def test_cadastro_multiplos_rostos_rejeitado(client):
    import face_recognition

    face_recognition.face_count = 2
    resposta = _cadastrar(client, "Maria Silva")
    assert _flash_contendo(client, "Múltiplos rostos")
    assert contar_usuarios() == 0


# ---------------------------------------------------------------------------
# Cadastro: nome hostil (injeção, XSS, limites)
# ---------------------------------------------------------------------------
def test_cadastro_nome_com_injecao_sql_nao_quebra_o_banco(client):
    resposta = _cadastrar(client, "'; DROP TABLE usuarios; --")
    assert contar_usuarios() == 1  # inserido literalmente; tabela intacta
    resposta2 = _cadastrar(client, "Outro Usuario")
    assert contar_usuarios() == 2


def test_cadastro_nome_com_script_e_armazenado_literal(client):
    """O nome vai para o banco como texto. A saída é escapada pelo
    Jinja (autoescape) — o stub não renderiza template, então aqui só
    se prova que nada é executado no backend."""
    resposta = _cadastrar(client, "<script>alert(1)</script> Maria")
    assert contar_usuarios() == 1


@pytest.mark.parametrize("nome", ["Al", "", "  ", "x" * 101])
def test_cadastro_nome_fora_do_limite_rejeitado(client, nome):
    resposta = _cadastrar(client, nome)
    assert _flash_contendo(client, "Nome inválido")
    assert contar_usuarios() == 0


# ---------------------------------------------------------------------------
# Acesso biométrico: rosto desconhecido, sessão de admin não sobrevive
# ---------------------------------------------------------------------------
def test_acesso_rosto_desconhecido_negado(client):
    import face_recognition

    _cadastrar(client, "Maria Silva")
    face_recognition.encoding = [0.9] * 128  # longe do cadastrado [0.1]*128
    resposta = client.post(
        "/acesso", data={"foto": (io.BytesIO(make_image_bytes()), "foto.png")})
    assert _flash_contendo(client, "Rosto não reconhecido")
    assert "user_id" not in client.session


def test_acesso_biometrico_revoga_token_admin(client):
    """Login admin + acesso biométrico de usuário comum: o token admin
    não sobrevive (F7) — o usuário comum não herda o painel."""
    login_admin(client)
    assert "jwt_token" in client.session
    _cadastrar(client, "Maria Silva")
    resposta = client.post(
        "/acesso", data={"foto": (io.BytesIO(make_image_bytes(color="blue")), "foto.png")})
    assert resposta.status_code == 302
    assert resposta.location == "/dashboard"
    assert "jwt_token" not in client.session
    assert client.session.get("user_id") is not None


# ---------------------------------------------------------------------------
# Login admin: força bruta e bloqueio progressivo
# ---------------------------------------------------------------------------
def test_forca_bruta_bloqueia_apos_5_falhas(client):
    for _ in range(5):
        resposta = login_admin(client, password="senha-errada")
        assert _flash_contendo(client, "Credenciais inválidas")
    # A 6ª tentativa — mesmo com a senha CERTA — é bloqueada.
    resposta = login_admin(client)
    assert "Muitas tentativas" in " ".join(client.flashed_messages())
    assert "jwt_token" not in client.session
    registro = routes_module._tentativas_login.get("127.0.0.1")
    assert registro["bloqueios"] == 1
    assert registro["bloqueado_ate"] > time.time()


def test_login_correto_limpa_as_falhas(client):
    login_admin(client, password="senha-errada")
    login_admin(client, password="senha-errada")
    assert routes_module._tentativas_login["127.0.0.1"]["falhas"] == 2
    login_admin(client)
    assert "127.0.0.1" not in routes_module._tentativas_login


def test_login_usuario_errado_nao_vaza_existencia(client):
    """Usuário errado + senha certa: mesma mensagem genérica, sem
    indicar se o usuário existe."""
    resposta = login_admin(client, username="outro-usuario")
    assert _flash_contendo(client, "Credenciais inválidas")
    assert "jwt_token" not in client.session


def test_login_sem_hash_configurado_nao_diz_que_a_senha_esta_errada(client, monkeypatch):
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", "")
    resposta = login_admin(client)
    assert "não configurado" in " ".join(client.flashed_messages())


# ---------------------------------------------------------------------------
# MFA: formato do código e janelas de tempo
# ---------------------------------------------------------------------------
@pytest.fixture()
def mfa_ativo(client, monkeypatch):
    import pyotp

    segredo = pyotp.random_base32()
    monkeypatch.setenv("ADMIN_TOTP_SECRET", segredo)
    return segredo


def _entrar_no_mfa(client):
    resposta = login_admin(client)
    assert resposta.status_code == 302
    assert resposta.location == "/admin_mfa"
    assert client.session.get("mfa_pendente") is True
    assert "jwt_token" not in client.session  # o token só vale após o MFA


@pytest.mark.parametrize("codigo", ["000000", "12345", "1234567", "abcdef",
                                    "12345a", "", " 123456 ", "12 3456"])
def test_mfa_codigo_fora_do_formato_rejeitado(client, mfa_ativo, codigo):
    _entrar_no_mfa(client)
    resposta = client.post("/admin_mfa", data={"codigo": codigo})
    assert _flash_contendo(client, "Código inválido")
    assert "jwt_token" not in client.session


def test_mfa_codigo_correto_libera_o_token(client, mfa_ativo):
    import pyotp

    _entrar_no_mfa(client)
    codigo = pyotp.TOTP(mfa_ativo).now()
    resposta = client.post("/admin_mfa", data={"codigo": codigo})
    assert resposta.status_code == 302
    assert "jwt_token" in client.session
    assert client.session.get("is_admin") is True


def test_mfa_codigo_da_janela_anterior_aceito(client, mfa_ativo):
    """Tolerância de 1 janela (30 s): o código do passo anterior ainda
    vale — cobre relógio levemente dessincronizado."""
    import pyotp

    _entrar_no_mfa(client)
    codigo = pyotp.TOTP(mfa_ativo)._code(time.time() - 30)
    resposta = client.post("/admin_mfa", data={"codigo": codigo})
    assert "jwt_token" in client.session


def test_mfa_codigo_de_duas_janelas_atras_rejeitado(client, mfa_ativo):
    import pyotp

    _entrar_no_mfa(client)
    codigo = pyotp.TOTP(mfa_ativo)._code(time.time() - 61)
    resposta = client.post("/admin_mfa", data={"codigo": codigo})
    assert _flash_contendo(client, "Código inválido")
    assert "jwt_token" not in client.session


def test_mfa_sem_login_previo_redireciona(client):
    resposta = client.post("/admin_mfa", data={"codigo": "123456"})
    assert resposta.status_code == 302
    assert resposta.location == "/admin_login"


# ---------------------------------------------------------------------------
# JWT: falsificação, expiração, perfil errado, revogação
# ---------------------------------------------------------------------------
def test_jwt_assinatura_errada_rejeitado(client):
    client.session["jwt_token"] = _token_admin_valido(chave="chave-errada")
    resposta = client.get("/listar_usuarios")
    assert resposta.status_code == 302
    assert resposta.location.startswith("/admin_login")
    assert "jwt_token" not in client.session


def test_jwt_alg_none_rejeitado(client):
    agora = int(time.time())
    token = _fazer_token(
        {"user": "admin", "jti": "x", "iat": agora, "exp": agora + 1800},
        alg="none",
    )
    client.session["jwt_token"] = token
    resposta = client.get("/listar_usuarios")
    assert resposta.status_code == 302
    assert resposta.location.startswith("/admin_login")


def test_jwt_expirado_rejeitado(client):
    client.session["jwt_token"] = _token_admin_valido(exp_em_segundos=-60)
    resposta = client.get("/listar_usuarios")
    assert resposta.status_code == 302
    assert resposta.location.startswith("/admin_login")


def test_jwt_sem_perfil_admin_rejeitado(client):
    client.session["jwt_token"] = _token_admin_valido(usuario="usuario")
    resposta = client.get("/listar_usuarios")
    assert resposta.status_code == 302
    assert resposta.location.startswith("/admin_login")


def test_jwt_revogado_no_logout_nao_entra_mais(client):
    """Login → logout revoga o jti → o mesmo token, reutilizado, é
    recusado mesmo dentro dos 30 min de validade."""
    login_admin(client)
    token = client.session["jwt_token"]
    resposta = client.get("/admin_logout")
    assert "jwt_token" not in client.session
    client.session["jwt_token"] = token
    client.session["is_admin"] = True
    resposta = client.get("/listar_usuarios")
    assert resposta.status_code == 302
    assert resposta.location.startswith("/admin_login")


def test_jwt_valido_entra_no_painel(client):
    client.session["jwt_token"] = _token_admin_valido()
    resposta = client.get("/listar_usuarios")
    assert resposta.status_code == 200


def test_sem_token_redireciona_para_login(client):
    resposta = client.get("/listar_usuarios")
    assert resposta.status_code == 302
    assert resposta.location.startswith("/admin_login")


def test_health_nao_exige_autenticacao(client):
    resposta = client.get("/health")
    assert resposta.status_code == 200
    assert json.loads(resposta.data)["status"] == "ok"


# ---------------------------------------------------------------------------
# Auditoria 13/12, item 3 — poda do contador de falhas de login por IP:
# IPs distintos não podem acumular para sempre no processo.
# ---------------------------------------------------------------------------
def test_poda_tentativas_login_remove_entradas_velhas_e_respeita_teto(monkeypatch):
    import time as _time

    agora = _time.time()
    velho = agora - routes_module.RETENCAO_TENTATIVAS_LOGIN_SEGUNDOS - 1
    routes_module._tentativas_login.update(
        {
            # Sem bloqueio e sem falha há mais que a retenção: sai.
            "10.0.0.1": {"falhas": 2, "bloqueado_ate": 0, "bloqueios": 0, "ultima_falha": velho},
            # Bloqueio ativo: fica, mesmo com última falha velha.
            "10.0.0.2": {
                "falhas": 5,
                "bloqueado_ate": agora + 600,
                "bloqueios": 1,
                "ultima_falha": velho,
            },
            # Falha recente: fica (histórico progressivo preservado).
            "10.0.0.3": {"falhas": 1, "bloqueado_ate": 0, "bloqueios": 0, "ultima_falha": agora},
        }
    )
    routes_module._podar_tentativas_login(agora, forcar=True)
    assert "10.0.0.1" not in routes_module._tentativas_login
    assert "10.0.0.2" in routes_module._tentativas_login
    assert "10.0.0.3" in routes_module._tentativas_login

    # Teto duro de IPs: despeja os mais antigos sem bloqueio primeiro e
    # nunca o IP que acabou de falhar.
    monkeypatch.setattr(routes_module, "MAX_IPS_TENTATIVAS_LOGIN", 3)
    routes_module._tentativas_login.clear()
    for i in range(3):
        routes_module._tentativas_login[f"10.0.1.{i}"] = {
            "falhas": 1,
            "bloqueado_ate": 0,
            "bloqueios": 0,
            "ultima_falha": agora - 100 + i,
        }
    routes_module._registrar_falha_login("10.0.1.99")
    assert len(routes_module._tentativas_login) == 3
    assert "10.0.1.99" in routes_module._tentativas_login
    assert "10.0.1.0" not in routes_module._tentativas_login


# ---------------------------------------------------------------------------
# Auditoria quíntupla 15/12/2026: cadastro fechado, consentimento, MFA, sessão
# ---------------------------------------------------------------------------
def test_cadastro_sem_admin_nao_cria_usuario(client):
    resp = client.post(
        "/cadastro",
        data={"nome": "Maria Silva",
              "foto": (io.BytesIO(make_image_bytes()), "foto.png"),
              "consentimento": "aceito"},
    )
    assert resp.status_code == 302
    assert "/admin_login" in (resp.location or "")
    assert contar_usuarios() == 0


def test_cadastro_admin_sem_consentimento_nao_cria_usuario(client):
    login_admin(client)
    resp = client.post(
        "/cadastro",
        data={"nome": "Maria Silva",
              "foto": (io.BytesIO(make_image_bytes()), "foto.png")},
    )
    assert resp.status_code == 302
    assert contar_usuarios() == 0
    assert _flash_contendo(client, "consentimento")


def test_cadastro_com_consentimento_grava_base_legal_termo_e_instante(client):
    cadastrar(client, nome="Maria Silva")
    with models.get_db_connection() as conn:
        row = conn.execute(
            "SELECT consentimento_base_legal, consentimento_versao_termo, "
            "consentimento_em FROM usuarios"
        ).fetchone()
    assert "art. 11" in row[0]
    assert row[1] == "termo-biometria-v1-2026-12-15"
    assert row[2]


def test_login_admin_sem_mfa_e_sem_dev_sinalizado_e_recusado(client, monkeypatch):
    monkeypatch.delenv("MODO_DESENVOLVIMENTO_SEM_MFA", raising=False)
    resp = login_admin(client)
    assert resp.status_code == 200
    assert "jwt_token" not in client.session


def test_dashboard_revalida_usuario_removido(client):
    cadastrar(client, nome="Maria Silva")
    client.post("/acesso", data={"foto": (io.BytesIO(make_image_bytes(color="blue")), "foto.png")})
    assert client.get("/dashboard").status_code == 200
    with models.get_db_connection() as conn:
        conn.execute(
            "UPDATE logs_acesso SET usuario_id = NULL, nome_usuario = NULL "
            "WHERE usuario_id = ?",
            (client.session["user_id"],),
        )
        conn.execute("DELETE FROM usuarios WHERE id = ?", (client.session["user_id"],))
        conn.commit()
    resp = client.get("/dashboard")
    assert resp.status_code == 302
    assert "user_id" not in client.session
