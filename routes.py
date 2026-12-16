"""Rotas da aplicação: cadastro, acesso biométrico e painel administrativo."""

import hmac
import json
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse

import face_recognition
import jwt
import numpy as np
import pyotp
from decouple import config
from flask import (
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import check_password_hash, generate_password_hash

# Import com efeito colateral documentado: registra o esquema ``sqlite``
# no ``limits`` (ver limiter_storage.py), sem o qual o ``storage_uri``
# abaixo seria rejeitado como desconhecido.
from limiter_storage import SQLiteStorage  # noqa: F401
from models import (
    cifrar_encoding,
    decifrar_encoding,
    get_db_connection,
    revogar_token,
    token_revogado,
)
from utils import (
    arquivo_permitido,
    dhash_imagem,
    eh_replay,
    nome_arquivo_seguro,
    registrar_log,
    resize_image,
    validar_imagem,
)

# ---------------------------------------------------------------------------
# Constantes de segurança
# ---------------------------------------------------------------------------
TOLERANCIA_RECONHECIMENTO = 0.6  # limiar do face_recognition.compare_faces
SESSAO_ADMIN_SEGUNDOS = 1800  # 30 minutos
MAX_TENTATIVAS_LOGIN = 5
BLOQUEIO_LOGIN_SEGUNDOS = 300  # 5 minutos (primeiro bloqueio)
BLOQUEIO_MAXIMO_SEGUNDOS = 3600  # 1 hora (teto do bloqueio progressivo)
MAX_NOME_USUARIO = 100  # caracteres (validação de entrada do cadastro)
VERSAO_TERMO_CONSENTIMENTO = "termo-biometria-v1-2026-12-15"
# Poda do contador de falhas por IP (auditoria 13/12, item 3): sem poda,
# cada IP distinto virava uma entrada para sempre no processo. Entrada
# sem bloqueio ativo e sem falha há RETENCAO é removida; acima do teto
# de IPs, as entradas mais antigas (sem bloqueio primeiro) são despejadas.
MAX_IPS_TENTATIVAS_LOGIN = 10_000
RETENCAO_TENTATIVAS_LOGIN_SEGUNDOS = 24 * 3600  # 24 h
_PODA_TENTATIVAS_INTERVALO_SEGUNDOS = 60  # varredura no máximo 1x/min

# Tentativas de login por IP (memória do processo). Atrás de um proxy
# reverso, configure TRUSTED_PROXIES (ver app.py) para que o
# ``request.remote_addr`` seja o IP real do cliente; sem isso, o bloqueio
# passa a ser global (um atacante pode travar o login de todos). O
# contador é zerado a cada reinício e não funciona com múltiplos workers:
# ele é a SEGUNDA camada — a primeira é o Flask-Limiter com backend
# persistente em SQLite (ver ``register_routes``), que sobrevive a
# reinícios e vale para todos os workers.
_tentativas_login: dict = {}
_ultima_poda_tentativas_login: float = 0.0

# Rate limiting (Flask-Limiter, backend persistente em SQLite — ver
# ``limiter_storage.py``). Padrão: ``instance/limiter.db``; sobrescreva
# com RATELIMIT_STORAGE_URI (ex.: outro caminho, ou ``redis://...`` se um
# dia houver Redis — o ``limits`` aceita o esquema nativamente).
_RATELIMIT_STORAGE_URI_PADRAO = "sqlite://" + os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "instance", "limiter.db"
)

# Hash dummy (de senha aleatória, gerada a cada inicialização) usado quando
# o usuário informado está errado: o hash é sempre verificado, para que o
# tempo de resposta não revele se o usuário existe (F8).
_HASH_DUMMY = generate_password_hash(secrets.token_hex(16))


def _redirecionamento_interno_seguro(proximo: str) -> bool:
    """Aceita apenas caminhos relativos no mesmo host.

    O ``urlparse`` é o check que o CodeQL reconhece como sanitizador de
    open redirect (``py/url-redirection``): exige esquema e netloc vazios,
    ou seja, o destino não tem host — é um caminho local. Os checks
    adicionais cobrem o que o ``urlparse`` não detecta sozinho:
    ``//evil.com``, ``///evil.com``, ``/\\evil.com`` e ``/\\/evil.com``
    (os navegadores normalizam ``///`` e ``\\`` como ``//``, o que
    transformaria o caminho em URL externa) e ``%2F``/``%5C`` (barra e
    barra invertida codificadas: ``/%2Fevil.com`` pode ser decodificado
    para ``//evil.com`` por algum proxy no caminho até o navegador).
    """
    if not proximo:
        return False
    parsed = urlparse(proximo)
    if parsed.scheme or parsed.netloc:
        return False
    if not proximo.startswith("/") or proximo.startswith("//"):
        return False
    if "\\" in proximo:
        return False
    normalizado = proximo.lower()
    if "%2f" in normalizado or "%5c" in normalizado:
        return False
    return True


# Rotas internas que podem ser destino do redirect pós-login (``next``).
# O mapa é a allowlist: o destino do redirect SEMPRE vem daqui — string
# constante, nunca do texto do usuário. É o que quebra o fluxo de dado
# do usuário até o redirect (o CodeQL não reconhece urlparse/urljoin
# como sanitizador de open redirect — nem o helper, nem inline, nem o
# is_safe_url canônico; as três formas foram tentadas e o alerta
# persistiu). A query string é descartada: o ``login_required`` nunca
# gera ``next`` com query (usa ``request.path``), então o fluxo do app
# não perde nada; só URL montada à mão perde a query.
_ROTAS_REDIRECT_PERMITIDAS = {
    "/": "/",
    "/acesso": "/acesso",
    "/admin_login": "/admin_login",
    "/admin_logout": "/admin_logout",
    "/admin_mfa": "/admin_mfa",
    "/cadastro": "/cadastro",
    "/dashboard": "/dashboard",
    "/health": "/health",
    "/listar_usuarios": "/listar_usuarios",
    "/sair": "/sair",
    "/visualizar_logs": "/visualizar_logs",
}


def _destino_redirect_seguro(proximo: str) -> str:
    """Resolve o destino do redirect pós-login para um caminho constante.

    Devolve o caminho da allowlist (ou ``/listar_usuarios`` como padrão).
    O valor devolvido nunca carrega texto do usuário: vem do mapa fixo.
    """
    if not _redirecionamento_interno_seguro(proximo):
        return "/listar_usuarios"
    caminho = urlparse(proximo).path
    return _ROTAS_REDIRECT_PERMITIDAS.get(caminho, "/listar_usuarios")


def _revogar_token_da_sessao() -> None:
    """Revoga o JWT da sessão (logout), se houver um válido.

    Decodifica o token (assinatura + expiração verificadas — um token
    expirado já está morto e não precisa de revogação) e registra o
    ``jti`` na blocklist até a expiração. Nunca levanta exceção: um
    logout não pode dar 500 porque o token estava inválido.
    """
    token = session.get("jwt_token")
    if not token:
        return
    try:
        payload = jwt.decode(
            token,
            current_app.config["JWT_SECRET_KEY"],
            algorithms=["HS256"],
        )
        jti = payload.get("jti")
        exp = payload.get("exp")
        if jti and exp:
            revogar_token(jti, float(exp))
    except jwt.PyJWTError:
        return


def login_required(f):
    """Exige um token JWT de administrador válido na sessão."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = session.get("jwt_token")
        if not token:
            flash("Acesso não autorizado. Faça login como administrador.", "error")
            return redirect(url_for("admin_login", next=request.path))
        try:
            payload = jwt.decode(
                token,
                current_app.config["JWT_SECRET_KEY"],
                algorithms=["HS256"],
            )
            if payload.get("user") != "admin":
                raise jwt.InvalidTokenError("Token sem perfil de administrador")
            # Revogação no logout (blocklist por ``jti`` — pente fino
            # final 2026-12-06): um token revogado não entra mais,
            # mesmo dentro dos 30 min de validade.
            if payload.get("jti") and token_revogado(payload["jti"]):
                raise jwt.InvalidTokenError("Token revogado (logout)")
        except jwt.PyJWTError:
            session.pop("jwt_token", None)
            session.pop("is_admin", None)
            flash("Sessão inválida ou expirada. Faça login novamente.", "error")
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return decorated_function


def _podar_tentativas_login(
    agora: float | None = None, forcar: bool = False, proteger: str | None = None
) -> None:
    """Remove entradas velhas do contador e impõe o teto de IPs.

    Remove quem não está bloqueado e não falha há mais de
    RETENCAO_TENTATIVAS_LOGIN_SEGUNDOS (o histórico de bloqueios
    progressivos só é esquecido depois dessa janela). Se ainda assim
    passar de MAX_IPS_TENTATIVAS_LOGIN, despeja as entradas mais
    antigas — primeiro as sem bloqueio ativo, por última falha; só
    despeja bloqueada se todas estiverem bloqueadas (teto de memória
    vence, e o Flask-Limiter persistente continua sendo a 1ª camada).
    A varredura roda no máximo 1x/min, salvo ``forcar`` (testes/teto).
    """
    global _ultima_poda_tentativas_login
    agora = time.time() if agora is None else agora
    if (
        not forcar
        and len(_tentativas_login) <= MAX_IPS_TENTATIVAS_LOGIN
        and agora - _ultima_poda_tentativas_login < _PODA_TENTATIVAS_INTERVALO_SEGUNDOS
    ):
        return
    _ultima_poda_tentativas_login = agora
    expirados = [
        ip
        for ip, registro in _tentativas_login.items()
        if registro.get("bloqueado_ate", 0) <= agora
        and agora - registro.get("ultima_falha", registro.get("bloqueado_ate", 0))
        > RETENCAO_TENTATIVAS_LOGIN_SEGUNDOS
    ]
    for ip in expirados:
        del _tentativas_login[ip]
    excesso = len(_tentativas_login) - MAX_IPS_TENTATIVAS_LOGIN
    if excesso > 0:
        ordenados = sorted(
            (
                item
                for item in _tentativas_login.items()
                if item[0] != proteger
            ),
            key=lambda item: (
                item[1].get("bloqueado_ate", 0) > agora,
                item[1].get("ultima_falha", item[1].get("bloqueado_ate", 0)),
            ),
        )
        for ip, _registro in ordenados[:excesso]:
            del _tentativas_login[ip]


def _login_bloqueado(ip: str) -> bool:
    registro = _tentativas_login.get(ip)
    if not registro:
        return False
    if registro["falhas"] >= MAX_TENTATIVAS_LOGIN:
        if time.time() < registro["bloqueado_ate"]:
            return True
        # Bloqueio expirou: zera as falhas mas MANTÉM o contador de
        # bloqueios — o próximo bloqueio será mais longo (progressivo).
        registro["falhas"] = 0
    return False


def _registrar_falha_login(ip: str) -> None:
    agora = time.time()
    _podar_tentativas_login(agora)
    registro = _tentativas_login.setdefault(
        ip, {"falhas": 0, "bloqueado_ate": 0, "bloqueios": 0, "ultima_falha": agora}
    )
    registro["falhas"] += 1
    registro["ultima_falha"] = agora
    if registro["falhas"] >= MAX_TENTATIVAS_LOGIN:
        # Bloqueio PROGRESSIVO (camada adicional 2026-12-06): a duração
        # dobra a cada bloqueio (5, 10, 20, 40 min) até o teto de 1 h.
        # O primeiro bloqueio continua sendo de 5 minutos — o
        # comportamento documentado e testado não muda.
        registro["bloqueios"] = registro.get("bloqueios", 0) + 1
        duracao = min(
            BLOQUEIO_LOGIN_SEGUNDOS * (2 ** (registro["bloqueios"] - 1)),
            BLOQUEIO_MAXIMO_SEGUNDOS,
        )
        registro["bloqueado_ate"] = agora + duracao
    if len(_tentativas_login) > MAX_IPS_TENTATIVAS_LOGIN:
        _podar_tentativas_login(agora, forcar=True, proteger=ip)


def _codigo_mfa_valido(codigo: str) -> bool:
    """Verifica o código TOTP do admin (segredo em ADMIN_TOTP_SECRET).

    Devolve False quando o MFA não está configurado ou o segredo é
    inválido (nunca levanta: um segredo malformado não pode dar 500 no
    login — o admin fica sem conseguir concluir o segundo fator e o erro
    vai para o log).
    """
    segredo = config("ADMIN_TOTP_SECRET", default=None)
    if not segredo:
        return False
    codigo = (codigo or "").strip()
    # Validação de entrada do código: TOTP tem sempre 6 dígitos. Sem
    # isto, qualquer string chegaria ao pyotp (que a rejeitaria, mas
    # sem o formato explícito validado antes de usar).
    if len(codigo) != 6 or not codigo.isdigit():
        return False
    try:
        return bool(pyotp.TOTP(segredo).verify(codigo, valid_window=1))
    except Exception:  # noqa: BLE001 - segredo base32 inválido, etc.
        current_app.logger.error("ADMIN_TOTP_SECRET inválido", exc_info=True)
        return False


def _limpar_estado_mfa() -> None:
    """Remove da sessão todo o estado do segundo fator (MFA)."""
    session.pop("mfa_pendente", None)
    session.pop("mfa_token", None)
    session.pop("mfa_next", None)


def _caminho_dentro_da_pasta(caminho: str, pasta: str) -> str:
    """Resolve o caminho e garante que ele está dentro de ``pasta``.

    Sanitizador de path traversal (``py/path-injection``): resolve o
    ``abspath`` dos dois lados e exige que o caminho resolvido esteja
    dentro da pasta (``commonpath``). Levanta ``ValueError`` fora dela.
    Devolve o caminho absoluto resolvido.
    """
    base = os.path.abspath(pasta)
    resolvido = os.path.abspath(caminho)
    if os.path.commonpath([resolvido, base]) != base:
        raise ValueError("Caminho fora da pasta permitida.")
    return resolvido


def _salvar_upload_temporario(foto, pasta_upload: str) -> str:
    """Valida e salva o upload em arquivo temporário com nome único.

    Retorna o caminho completo do arquivo salvo.
    Levanta ``ValueError`` com mensagem amigável em caso de problema.
    """
    if not foto or not foto.filename:
        raise ValueError("Nenhuma foto selecionada.")
    if not arquivo_permitido(foto.filename):
        raise ValueError("Formato não permitido. Envie uma imagem JPG ou PNG.")
    os.makedirs(pasta_upload, exist_ok=True)
    nome = os.path.basename(nome_arquivo_seguro(foto.filename))
    caminho = _caminho_dentro_da_pasta(
        os.path.join(pasta_upload, nome), pasta_upload
    )
    try:
        foto.save(caminho)
        validar_imagem(caminho)
    except Exception:
        # A foto é dado biométrico: se a validação falhar, o arquivo não
        # pode permanecer em disco — o chamador não conheceria o caminho
        # para removê-lo no ``finally`` (``caminho_foto`` ficaria ``None``).
        _remover_arquivo(caminho)
        raise
    return caminho


def _preparar_imagem(caminho_foto: str) -> None:
    """Redimensiona a imagem temporária para acelerar o processamento.

    O caminho é validado contra a pasta de uploads antes de abrir e de
    salvar (mesma regra de ``_salvar_upload_temporario``): nada fora da
    pasta é lido nem escrito.
    """
    pasta_upload = current_app.config["UPLOAD_FOLDER"]
    caminho_seguro = _caminho_dentro_da_pasta(caminho_foto, pasta_upload)
    imagem_redimensionada = resize_image(caminho_seguro)
    imagem_redimensionada.save(caminho_seguro)


def _extrair_encoding(caminho_foto: str) -> list:
    """Detecta o rosto da imagem e retorna o encoding (lista de 128 floats).

    Levanta ``ValueError`` quando nenhum rosto ou mais de um rosto é detectado.
    """
    imagem = face_recognition.load_image_file(caminho_foto)
    rostos = face_recognition.face_encodings(imagem)
    if len(rostos) == 0:
        raise ValueError("Nenhum rosto detectado. Envie uma foto frontal clara.")
    if len(rostos) > 1:
        raise ValueError("Múltiplos rostos detectados. Envie uma foto com apenas uma pessoa.")
    return rostos[0].tolist()


def _remover_arquivo(caminho) -> None:
    if caminho and os.path.exists(caminho):
        try:
            os.remove(caminho)
        except OSError:
            current_app.logger.warning("Não foi possível remover %s", caminho)


def register_routes(app):
    # --- Rate limiting com backend persistente (SQLite) --------------------
    # Limites padrão para todas as rotas + limites por rota abaixo.
    # Estratégia de janela fixa: é a única que o backend SQLite próprio
    # implementa (ver limiter_storage.py).
    storage_uri = config(
        "RATELIMIT_STORAGE_URI", default=_RATELIMIT_STORAGE_URI_PADRAO
    )
    limiter = Limiter(
        get_remote_address,
        app=app,
        default_limits=["200 per day", "50 per hour"],
        storage_uri=storage_uri,
        strategy="fixed-window",
    )
    app.config["RATELIMIT_STORAGE_URI"] = storage_uri

    @app.route("/health")
    @limiter.exempt
    def health():
        """Health-check para o orquestrador (Docker HEALTHCHECK, probes).

        Sem autenticação e fora do rate limiting: é o endpoint que diz se
        o processo está de pé. Não expõe versão nem detalhe interno.
        """
        return jsonify({"status": "ok"})

    @app.route("/")
    def index():
        return redirect(url_for("acesso"))

    @app.route("/cadastro", methods=["GET", "POST"])
    @limiter.limit("20 per minute", methods=["POST"])
    @login_required
    def cadastro():
        # Cadastro biométrico NÃO é aberto: só administrador autenticado
        # cadastra, e só com consentimento específico e destacado do
        # titular (LGPD art. 11, I), registrado no banco com base legal,
        # versão do termo e instante do aceite. Sem aceite válido, a foto
        # nem é salva. (Auditoria quíntupla 15/12/2026.)
        if request.method == "POST":
            nome = (request.form.get("nome") or "").strip()
            foto = request.files.get("foto")
            if request.form.get("consentimento") != "aceito":
                flash(
                    "Cadastro recusado: é obrigatório o consentimento específico "
                    "e destacado do titular para tratar a biometria (LGPD art. 11).",
                    "error",
                )
                registrar_log("CADASTRO", "FALHA", "Sem consentimento registrado")
                return redirect(url_for("cadastro"))
            caminho_foto = None
            try:
                if not nome or len(nome) < 3 or len(nome) > MAX_NOME_USUARIO:
                    flash(
                        "Nome inválido. Informe o nome completo (mínimo de 3 "
                        f"e máximo de {MAX_NOME_USUARIO} caracteres).",
                        "error",
                    )
                    return redirect(url_for("cadastro"))
                caminho_foto = _salvar_upload_temporario(foto, app.config["UPLOAD_FOLDER"])
                _preparar_imagem(caminho_foto)
                foto_dhash = dhash_imagem(caminho_foto)
                inicio = time.time()
                encoding_rosto = _extrair_encoding(caminho_foto)
                tempo = time.time() - inicio
                current_app.logger.info("Cadastro: rosto processado em %.2fs", tempo)
                with get_db_connection() as conn:
                    conn.execute(
                        "INSERT INTO usuarios (nome, encoding_rosto, "
                        "consentimento_base_legal, consentimento_versao_termo, "
                        "consentimento_em, foto_dhash) VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            nome,
                            cifrar_encoding(encoding_rosto),  # biometria cifrada em repouso (B4/B7)
                            "consentimento (LGPD art. 11, I)",
                            VERSAO_TERMO_CONSENTIMENTO,
                            datetime.now(timezone.utc).isoformat(),
                            foto_dhash,
                        ),
                    )
                    conn.commit()
                flash(f'Usuário "{nome}" cadastrado com sucesso!', "success")
                registrar_log("CADASTRO", "SUCESSO", f"Usuário {nome} cadastrado")
            except ValueError as exc:
                flash(str(exc), "error")
                registrar_log("CADASTRO", "FALHA", str(exc))
            except Exception:  # noqa: BLE001 - erro genérico vira mensagem amigável
                current_app.logger.exception("Erro no cadastro")
                flash("Erro durante o processamento. Tente novamente.", "error")
                registrar_log("CADASTRO", "FALHA", "Erro interno no processamento")
            finally:
                _remover_arquivo(caminho_foto)
            return redirect(url_for("cadastro"))
        return render_template("cadastro.html")

    @app.route("/acesso", methods=["GET", "POST"])
    @limiter.limit("20 per minute", methods=["POST"])
    def acesso():
        if request.method == "POST":
            foto = request.files.get("foto")
            caminho_foto = None
            try:
                caminho_foto = _salvar_upload_temporario(foto, app.config["UPLOAD_FOLDER"])
                _preparar_imagem(caminho_foto)
                dhash_acesso = dhash_imagem(caminho_foto)
                imagem = face_recognition.load_image_file(caminho_foto)
                encodings = face_recognition.face_encodings(imagem)
                if len(encodings) == 0:
                    raise ValueError("Nenhum rosto detectado. Envie uma foto frontal clara.")
                if len(encodings) > 1:
                    raise ValueError(
                        "Múltiplos rostos detectados. Envie uma foto com apenas uma pessoa."
                    )
                encoding = encodings[0]
                with get_db_connection() as conn:
                    usuarios = conn.execute(
                        "SELECT id, nome, encoding_rosto, foto_dhash FROM usuarios"
                    ).fetchall()
                for usuario in usuarios:
                    try:
                        encoding_banco = np.array(
                            decifrar_encoding(usuario["encoding_rosto"])
                        )
                    except Exception:  # registro adulterado/sem chave: pula, não derruba o acesso
                        current_app.logger.warning(
                            "encoding_rosto ilegível (id=%s) — registro ignorado",
                            usuario["id"],
                        )
                        continue
                    if face_recognition.compare_faces(
                        [encoding_banco], encoding, tolerance=TOLERANCIA_RECONHECIMENTO
                    )[0]:
                        # Anti-replay: a MESMA foto do cadastro (ou quase)
                        # nao autentica — foto nova obrigatoria. Nao e
                        # prova de vida; ver utils.eh_replay.
                        try:
                            dhash_cadastro = usuario["foto_dhash"]
                        except (IndexError, KeyError):
                            dhash_cadastro = None
                        if eh_replay(dhash_acesso, dhash_cadastro):
                            registrar_log(
                                "AUTH", "FALHA",
                                "Replay da foto de cadastro recusado",
                                usuario_id=usuario["id"],
                                nome_usuario=usuario["nome"],
                            )
                            raise ValueError(
                                "Esta parece ser a mesma foto do cadastro. "
                                "Envie uma foto nova, tirada agora."
                            )
                        # Um token admin pré-existente não sobrevive a um
                        # acesso biométrico de usuário comum (F7).
                        session.pop("jwt_token", None)
                        session.pop("is_admin", None)
                        _limpar_estado_mfa()
                        session.permanent = True
                        session["user_id"] = usuario["id"]
                        session["user_nome"] = usuario["nome"]
                        registrar_log(
                            "AUTH",
                            "SUCESSO",
                            f'Usuário {usuario["nome"]} autenticado',
                            usuario_id=usuario["id"],
                            nome_usuario=usuario["nome"],
                        )
                        return redirect(url_for("dashboard"))
                flash("Rosto não reconhecido.", "error")
                registrar_log("AUTH", "FALHA", "Rosto não encontrado")
            except ValueError as exc:
                flash(str(exc), "error")
                registrar_log("AUTH", "FALHA", str(exc))
            except Exception:  # noqa: BLE001 - erro genérico vira mensagem amigável
                current_app.logger.exception("Erro no acesso biométrico")
                flash("Erro durante o processamento. Tente novamente.", "error")
                registrar_log("AUTH", "FALHA", "Erro interno no processamento")
            finally:
                _remover_arquivo(caminho_foto)
            return redirect(url_for("acesso"))
        return render_template("acesso.html")

    @app.route("/admin_login", methods=["GET", "POST"])
    @limiter.limit("5 per minute", methods=["POST"])
    def admin_login():
        if request.method == "POST":
            ip = request.remote_addr or "desconhecido"
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            hash_senha = config("ADMIN_PASSWORD_HASH", default=None)
            if not hash_senha:
                # ``not`` cobre ``None`` E string vazia: o ``.env.example``
                # enviado traz ``ADMIN_PASSWORD_HASH=`` vazio, e um hash
                # vazio nunca deve chegar ao ``check_password_hash`` (F4).
                current_app.logger.error("ADMIN_PASSWORD_HASH não configurado")
                registrar_log("ACESSO", "FALHA", "Login admin não configurado")
                flash(
                    "Login administrativo não configurado. Contate o responsável.",
                    "error",
                )
                return render_template("admin_login.html")
            if _login_bloqueado(ip):
                flash(
                    "Muitas tentativas inválidas. Aguarde 5 minutos e tente novamente.",
                    "error",
                )
                registrar_log("ACESSO", "FALHA", f"Login bloqueado por tentativas (IP {ip})")
                return render_template("admin_login.html")
            usuario_esperado = config("ADMIN_USERNAME", default="admin")
            # Comparação em tempo constante + hash sempre verificado (com
            # um hash dummy quando o usuário está errado) para não vazar,
            # pelo tempo de resposta, se o usuário existe (F8).
            usuario_correto = hmac.compare_digest(
                username.encode("utf-8"), usuario_esperado.encode("utf-8")
            )
            hash_para_verificar = hash_senha if usuario_correto else _HASH_DUMMY
            senha_correta = check_password_hash(hash_para_verificar, password)
            if usuario_correto and senha_correta:
                _tentativas_login.pop(ip, None)
                agora = datetime.now(timezone.utc)
                token = jwt.encode(
                    {
                        "user": "admin",
                        # ``jti`` (identificador único do token): é o
                        # que a blocklist de logout revoga (ver
                        # ``_revogar_token_da_sessao`` e
                        # ``login_required``). O token passa pelo fluxo
                        # de MFA sem ser reemitido, então o ``jti``
                        # sobrevive ao segundo fator.
                        "jti": secrets.token_hex(16),
                        "iat": agora,
                        "exp": agora + timedelta(seconds=SESSAO_ADMIN_SEGUNDOS),
                    },
                    current_app.config["JWT_SECRET_KEY"],
                    algorithm="HS256",
                )
                # Rotaciona a sessão: nada da sessão anterior (ex.: sessão
                # de usuário comum) sobrevive ao login admin (F7).
                session.clear()
                session.permanent = True
                proximo = request.args.get("next") or ""
                if not _redirecionamento_interno_seguro(proximo):
                    proximo = ""
                # Segundo fator (MFA TOTP): com ADMIN_TOTP_SECRET
                # configurado, o JWT só passa a valer depois do código —
                # até lá ele fica guardado como ``mfa_token`` (o
                # ``login_required`` só aceita ``jwt_token``).
                if config("ADMIN_TOTP_SECRET", default=None):
                    session["mfa_pendente"] = True
                    session["mfa_token"] = token
                    session["mfa_next"] = _destino_redirect_seguro(proximo)
                    return redirect(url_for("admin_mfa"))
                if config("MODO_DESENVOLVIMENTO_SEM_MFA", default="") != "true":
                    # Fail-closed (B1): painel que lista/remove biometria
                    # não abre só com senha. A única exceção é o modo de
                    # desenvolvimento explicitamente sinalizado.
                    current_app.logger.error(
                        "Login admin recusado: ADMIN_TOTP_SECRET ausente e "
                        "MODO_DESENVOLVIMENTO_SEM_MFA não sinalizado"
                    )
                    registrar_log("ACESSO", "FALHA", "MFA do admin não configurado")
                    flash(
                        "Configuração incompleta: o segundo fator do "
                        "administrador (ADMIN_TOTP_SECRET) é obrigatório.",
                        "error",
                    )
                    return render_template("admin_login.html")
                current_app.logger.warning(
                    "MFA do admin desligado pelo modo de desenvolvimento sinalizado"
                )
                session["jwt_token"] = token
                session["is_admin"] = True
                flash("Login bem-sucedido!", "success")
                registrar_log("ACESSO", "SUCESSO", "Administrador autenticado")
                # Proteção contra open redirect: o destino vem da allowlist
                # (_destino_redirect_seguro) — nunca do texto do usuário.
                return redirect(_destino_redirect_seguro(proximo))
            _registrar_falha_login(ip)
            flash("Credenciais inválidas.", "error")
            registrar_log("ACESSO", "FALHA", "Credenciais inválidas")
        return render_template("admin_login.html")

    @app.route("/admin_mfa", methods=["GET", "POST"])
    @limiter.limit("5 per minute", methods=["POST"])
    def admin_mfa():
        """Segundo fator do login admin (TOTP, 6 dígitos).

        Só existe quando ADMIN_TOTP_SECRET está configurado; sem ele, o
        login admin é recusado (fail-closed), salvo modo de
        desenvolvimento explicitamente sinalizado. O código é
        verificado com tolerância de 1 janela (30 s para cada lado).
        """
        if not session.get("mfa_pendente"):
            flash("Faça login como administrador primeiro.", "error")
            return redirect(url_for("admin_login"))
        if request.method == "POST":
            codigo = request.form.get("codigo") or ""
            if _codigo_mfa_valido(codigo):
                token = session.get("mfa_token")
                proximo = session.get("mfa_next") or ""
                session.clear()
                session.permanent = True
                session["jwt_token"] = token
                session["is_admin"] = True
                flash("Login bem-sucedido!", "success")
                registrar_log("ACESSO", "SUCESSO", "Administrador autenticado (MFA)")
                if _redirecionamento_interno_seguro(proximo):
                    # O destino vem da allowlist (_destino_redirect_seguro),
                    # nunca do texto do usuário (ver admin_login).
                    return redirect(_destino_redirect_seguro(proximo))
                return redirect(url_for("listar_usuarios"))
            flash("Código inválido ou expirado.", "error")
            registrar_log("ACESSO", "FALHA", "Código MFA inválido")
        return render_template("admin_mfa.html")

    @app.route("/admin_logout")
    @login_required
    def admin_logout():
        _revogar_token_da_sessao()
        session.pop("jwt_token", None)
        session.pop("is_admin", None)
        _limpar_estado_mfa()
        flash("Logout realizado com sucesso!", "success")
        registrar_log("ACESSO", "SUCESSO", "Administrador deslogado")
        return redirect(url_for("admin_login"))

    @app.route("/listar_usuarios")
    @login_required
    def listar_usuarios():
        with get_db_connection() as conn:
            usuarios = conn.execute(
                "SELECT id, nome, data_cadastro FROM usuarios ORDER BY nome"
            ).fetchall()
        return render_template("admin_usuarios.html", usuarios=usuarios)

    @app.route("/remover_usuario/<int:usuario_id>", methods=["POST"])
    @limiter.limit("30 per minute", methods=["POST"])
    @login_required
    def remover_usuario(usuario_id):
        with get_db_connection() as conn:
            # Logs do titular são anonimizados antes da remoção (FK +
            # LGPD: nome/IP não ficam ligados a quem foi removido).
            conn.execute(
                "UPDATE logs_acesso SET usuario_id = NULL, nome_usuario = NULL "
                "WHERE usuario_id = ?",
                (usuario_id,),
            )
            cursor = conn.execute("DELETE FROM usuarios WHERE id = ?", (usuario_id,))
            conn.commit()
            removido = cursor.rowcount > 0
        if removido:
            flash("Usuário removido com sucesso!", "success")
            registrar_log("REMOCAO", "SUCESSO", f"Usuário ID {usuario_id} removido")
        else:
            flash("Usuário não encontrado.", "error")
            registrar_log(
                "REMOCAO", "FALHA", f"Tentativa de remover usuário inexistente (ID {usuario_id})"
            )
        return redirect(url_for("listar_usuarios"))

    @app.route("/visualizar_logs")
    @login_required
    def visualizar_logs():
        try:
            pagina = int(request.args.get("pagina", 1))
        except (TypeError, ValueError):
            pagina = 1
        por_pagina = 10
        with get_db_connection() as conn:
            total = conn.execute("SELECT COUNT(*) FROM logs_acesso").fetchone()[0]
            total_paginas = max(1, (total + por_pagina - 1) // por_pagina)
            pagina = max(1, min(pagina, total_paginas))
            offset = (pagina - 1) * por_pagina
            logs = conn.execute(
                """
                SELECT data_hora, usuario_id, nome_usuario, tipo_operacao,
                       status, detalhes, ip_origem
                FROM logs_acesso
                ORDER BY data_hora DESC
                LIMIT ? OFFSET ?
                """,
                (por_pagina, offset),
            ).fetchall()
        return render_template(
            "logs.html", logs=logs, pagina=pagina, total_paginas=total_paginas
        )

    @app.route("/dashboard")
    def dashboard():
        if "user_id" not in session:
            flash("Autentique-se com seu rosto para acessar o painel.", "error")
            return redirect(url_for("acesso"))
        # Sessão revalidada contra o banco: usuário removido pelo admin
        # perde o acesso na requisição seguinte, não só na expiração.
        with get_db_connection() as conn:
            existe = conn.execute(
                "SELECT 1 FROM usuarios WHERE id = ?", (session["user_id"],)
            ).fetchone()
        if not existe:
            session.pop("user_id", None)
            session.pop("user_nome", None)
            flash("Seu cadastro foi removido. Autentique-se novamente.", "error")
            return redirect(url_for("acesso"))
        return render_template("dashboard.html", nome_usuario=session.get("user_nome"))

    @app.route("/sair")
    def sair():
        session.pop("user_id", None)
        session.pop("user_nome", None)
        # "Encerrar sessão" também precisa deslogar o admin (F7) — e
        # revogar o JWT dele, para o token não continuar válido após
        # o logout (blocklist por ``jti``).
        _revogar_token_da_sessao()
        session.pop("jwt_token", None)
        session.pop("is_admin", None)
        _limpar_estado_mfa()
        flash("Sessão encerrada.", "success")
        return redirect(url_for("acesso"))
