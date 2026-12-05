"""Sistema de Reconhecimento Facial para Controle de Acesso.

Ponto de entrada da aplicação Flask.

Execução (a partir da raiz do projeto):
    python app.py

Variáveis de ambiente (ver ``.env.example``):
    SECRET_KEY, JWT_SECRET_KEY, ADMIN_USERNAME, ADMIN_PASSWORD_HASH,
    FLASK_DEBUG, SESSION_COOKIE_SECURE
"""

import os
import secrets
import time
from datetime import timedelta

from decouple import config
from flask import Flask, flash, redirect, url_for
from flask_wtf import CSRFProtect

from models import init_db
from routes import register_routes

# Limpeza da pasta de uploads: no máximo 1 vez a cada 10 minutos.
_INTERVALO_LIMPEZA_SEGUNDOS = 600
_ultima_limpeza = 0.0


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

    init_db()
    register_routes(app)

    @app.before_request
    def _limpar_uploads_antigos():
        """Remove uploads temporários com mais de 1 hora (com throttle)."""
        global _ultima_limpeza
        agora = time.time()
        if agora - _ultima_limpeza < _INTERVALO_LIMPEZA_SEGUNDOS:
            return
        _ultima_limpeza = agora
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
