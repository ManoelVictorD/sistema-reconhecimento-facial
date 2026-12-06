"""Sistema de Reconhecimento Facial para Controle de Acesso.

Ponto de entrada da aplicação Flask.

Execução (a partir da raiz do projeto):
    python app.py

Variáveis de ambiente (ver ``.env.example``):
    SECRET_KEY, JWT_SECRET_KEY, ADMIN_USERNAME, ADMIN_PASSWORD_HASH,
    ADMIN_TOTP_SECRET, FLASK_DEBUG, SESSION_COOKIE_SECURE,
    TALISMAN_FORCE_HTTPS, LOG_LEVEL, RATELIMIT_STORAGE_URI
"""

import json
import logging
import os
import secrets
import time
from datetime import timedelta

from decouple import config
from flask import Flask, flash, redirect, request, url_for
from flask_talisman import Talisman
from flask_wtf import CSRFProtect

from models import (
    RETENCAO_LOGS_DIAS,
    init_db,
    purgar_logs_antigos,
    purgar_tokens_expirados,
)
from routes import register_routes

# Limpeza da pasta de uploads: no máximo 1 vez a cada 10 minutos.
_INTERVALO_LIMPEZA_SEGUNDOS = 600
_ultima_limpeza = 0.0

# --- Content Security Policy (Flask-Talisman) ------------------------------
# ``'unsafe-inline'`` em style-src é necessário: os templates usam
# atributos ``style="..."`` inline (gradientes por página). Scripts são
# só os locais (``static/js``); fontes continuam no Google Fonts (link
# pré-existente nos templates) — só essas duas origens de fonte são
# permitidas. Nada de CDN para o resto: Pico.css é vendido em
# ``static/css/`` e os ícones são SVG inline (Lucide).
_CSP = {
    "default-src": "'self'",
    "style-src": ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
    "font-src": ["'self'", "https://fonts.gstatic.com"],
    "script-src": "'self'",
    "img-src": ["'self'", "data:"],
    "connect-src": "'self'",
    "frame-ancestors": "'none'",
    "base-uri": "'self'",
    "form-action": "'self'",
}


class _FormatadorJson(logging.Formatter):
    """Logs estruturados: uma linha JSON por evento, no stderr.

    Campos fixos: ``timestamp``, ``nivel``, ``logger``, ``mensagem``.
    Campos extras (quando passados via ``extra={...}``): ``metodo``,
    ``caminho``, ``status``, ``duracao_ms`` e ``evento``. Exceções vão em
    ``excecao`` (traceback formatado). O formato JSON permite filtrar e
    agregar os logs sem parser ad hoc (ex.: ``jq`` ou um coletor).
    """

    _CAMPOS_EXTRAS = ("metodo", "caminho", "status", "duracao_ms", "evento")

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "nivel": record.levelname,
            "logger": record.name,
            "mensagem": record.getMessage(),
        }
        for campo in self._CAMPOS_EXTRAS:
            if hasattr(record, campo):
                payload[campo] = getattr(record, campo)
        if record.exc_info:
            payload["excecao"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def _configurar_logs(app: Flask) -> None:
    """Troca o handler padrão do ``app.logger`` pelo formatador JSON."""
    nivel = config("LOG_LEVEL", default="INFO").upper()
    handler = logging.StreamHandler()
    handler.setFormatter(_FormatadorJson())
    app.logger.handlers = [handler]
    try:
        app.logger.setLevel(nivel)
    except ValueError:
        app.logger.setLevel(logging.INFO)


def create_app() -> Flask:
    """Cria e configura a aplicação Flask."""
    app = Flask(__name__)

    # --- Segredos: nenhum valor padrão fixo em código. --------------------
    secret_key = config("SECRET_KEY", default=None)
    if not secret_key:
        secret_key = secrets.token_hex(32)
        print(
            "AVISO: SECRET_KEY não definida — usando chave efêmera gerada "
            "nesta execução (as sessões serão invalidadas ao reiniciar). "
            "Defina SECRET_KEY no .env para produção."
        )
    app.secret_key = secret_key

    jwt_secret = config("JWT_SECRET_KEY", default=None)
    if not jwt_secret:
        jwt_secret = secrets.token_hex(32)
        print(
            "AVISO: JWT_SECRET_KEY não definida — usando chave efêmera. "
            "Defina JWT_SECRET_KEY no .env para produção."
        )
    app.config["JWT_SECRET_KEY"] = jwt_secret

    # --- Sessão e cookies --------------------------------------------------
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
    app.config["SESSION_COOKIE_NAME"] = "facial_auth_session"
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = config(
        "SESSION_COOKIE_SECURE", default=False, cast=bool
    )

    # --- Uploads -----------------------------------------------------------
    app.config["UPLOAD_FOLDER"] = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "fotos"
    )
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB

    # --- Proxy reverso (opcional, desativado por padrão) -------------------
    # Sem isto, atrás de um proxy reverso o ``request.remote_addr`` é o IP
    # do proxy: o rate limiting do login passa a ser global (um atacante
    # pode travar o login de todos). Ative SOMENTE atrás de um proxy
    # confiável, informando quantos proxies há na cadeia
    # (``TRUSTED_PROXIES=1`` para um único proxy reverso). Com a variável
    # ausente ou 0, o comportamento atual é mantido. O import é preguiçoso
    # para não custar nada quando o recurso não é usado.
    trusted_proxies = max(0, config("TRUSTED_PROXIES", default=0, cast=int))
    if trusted_proxies > 0:
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(
            app.wsgi_app, x_for=trusted_proxies, x_proto=trusted_proxies
        )

    CSRFProtect(app)

    # --- Security headers + CSP (Flask-Talisman) ---------------------------
    # ``force_https`` vem de env e é False por padrão: o dev local roda em
    # HTTP (127.0.0.1:5001) e um redirect para HTTPS quebraria o uso local.
    # Em produção (atrás de TLS), defina TALISMAN_FORCE_HTTPS=True.
    # ``session_cookie_secure`` segue a mesma variável de SESSION_COOKIE_SECURE
    # (o padrão do Talisman é True, o que quebraria a sessão no dev HTTP).
    Talisman(
        app,
        content_security_policy=_CSP,
        force_https=config("TALISMAN_FORCE_HTTPS", default=False, cast=bool),
        session_cookie_secure=config(
            "SESSION_COOKIE_SECURE", default=False, cast=bool
        ),
    )

    _configurar_logs(app)

    init_db()
    register_routes(app)

    @app.before_request
    def _marcar_inicio_requisicao():
        """Guarda o instante de início para o log de acesso."""
        request._inicio = time.time()

    @app.after_request
    def _log_requisicao(resposta):
        """Log de acesso estruturado (método, caminho, status, duração).

        O caminho e o método vêm do cliente: antes de logar, remove
        CR/LF para que um caminho malicioso não forge linhas no log
        (log injection, ``py/log-injection`` — o formatador JSON já
        escapa, isto é defesa em profundidade). O mesmo hook fixa o
        ``Permissions-Policy``: o app não usa câmera, microfone nem
        geolocalização via API — a foto chega por upload de arquivo
        (``<input type="file">`` sem ``capture``) — então o acesso é
        bloqueado, com ``camera=(self)`` para não quebrar um eventual
        seletor de arquivo com câmera do celular.
        """
        inicio = getattr(request, "_inicio", None)
        duracao = round((time.time() - inicio) * 1000, 1) if inicio else None
        metodo = request.method.replace("\r", "").replace("\n", "")
        caminho = request.path.replace("\r", "").replace("\n", "")
        resposta.headers["Permissions-Policy"] = (
            "camera=(self), microphone=(), geolocation=()"
        )
        app.logger.info(
            "requisicao",
            extra={
                "metodo": metodo,
                "caminho": caminho,
                "status": resposta.status_code,
                "duracao_ms": duracao,
            },
        )
        return resposta

    @app.before_request
    def _limpar_uploads_antigos():
        """Remove uploads temporários com mais de 1 hora (com throttle).

        Aproveita o mesmo throttle para executar a retenção de logs
        (LGPD): logs de acesso com mais de RETENCAO_LOGS_DIAS são
        removidos — ver ``docs/privacidade-lgpd.md``.
        """
        global _ultima_limpeza
        agora = time.time()
        if agora - _ultima_limpeza < _INTERVALO_LIMPEZA_SEGUNDOS:
            return
        _ultima_limpeza = agora
        removidos = purgar_logs_antigos(RETENCAO_LOGS_DIAS)
        if removidos:
            app.logger.info(
                "retencao de logs: %d registro(s) removido(s)", removidos
            )
        # Higiene da blocklist de JWT (ver models.purgar_tokens_expirados):
        # tokens revogados já expirados não precisam mais ficar na tabela.
        purgar_tokens_expirados()
        pasta = app.config["UPLOAD_FOLDER"]
        if not os.path.isdir(pasta):
            return
        try:
            for nome in os.listdir(pasta):
                caminho = os.path.join(pasta, nome)
                if os.path.isfile(caminho) and agora - os.path.getmtime(caminho) > 3600:
                    os.remove(caminho)
        except OSError:
            app.logger.warning("Falha na limpeza de uploads antigos", exc_info=True)

    @app.errorhandler(413)
    def _arquivo_muito_grande(erro):
        flash("Arquivo muito grande. O limite é de 16 MB.", "error")
        # O Referer é controlado pelo cliente: nunca redirecionar para ele.
        return redirect(url_for("acesso"))

    @app.errorhandler(404)
    def _nao_encontrado(erro):
        flash("Página não encontrada.", "error")
        return redirect(url_for("acesso"))

    return app


app = create_app()

if __name__ == "__main__":
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    app.run(
        host="127.0.0.1",
        port=5001,
        debug=config("FLASK_DEBUG", default=False, cast=bool),
    )
