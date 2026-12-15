"""Harness de testes do sistema-reconhecimento-facial.

Os testes rodam SEM as dependências pesadas: ``dlib`` e
``face_recognition`` são substituídos por stubs, assim como Flask,
Flask-WTF, ``python-decouple``, PyJWT e ``werkzeug.security`` (nenhum
deles precisa estar instalado). PIL, NumPy e SQLite são REAIS — o
mesmo desenho do teste de fumaça original (43 checagens, §6 do
``AUDIT-FIX-REPORT.md``).

O que cada stub faz — e onde ele difere do original:

* ``flask``: um Flask mínimo (rotas, ``test_client``, sessão por
  cliente, ``flash``, ``redirect``, ``url_for``, ``render_template``).
  NÃO executa templates Jinja de verdade: ``render_template`` devolve
  uma resposta 200 e registra ``(template, contexto)`` no cliente, para
  que os testes inspecionem o contexto (ex.: o painel não pode receber
  o encoding). O CSRF do Flask-WTF é um no-op (o comportamento real do
  CSRF não é exercitado aqui).
* ``face_recognition``: ``load_image_file`` devolve o caminho;
  ``face_encodings`` devolve ``face_count`` cópias de ``encoding``
  (controlado pelos testes); ``compare_faces`` compara por distância
  euclidiana com a tolerância informada.
* ``jwt``: HS256 real (HMAC-SHA256 + base64url), com verificação de
  assinatura e de ``exp``; datetimes viram timestamps inteiros, como
  no PyJWT real.
* ``werkzeug.security``: ``generate_password_hash``/``check_password_hash``
  com PBKDF2-HMAC-SHA256 (o Werkzeug real usa scrypt por padrão — o
  formato difere, o contrato é o mesmo). ``check_password_hash``
  devolve ``False`` para hash malformado (o Werkzeug real levanta
  ``ValueError``) e registra cada chamada em ``_calls`` (usado pelo
  teste F8). O ``ADMIN_PASSWORD_HASH`` de teste é gerado com este stub.
* ``decouple.config``: lê ``os.environ`` com ``default`` e ``cast``
  (bool/int), como o ``python-decouple`` real.
* ``dlib``: módulo vazio (o stub de ``face_recognition`` nunca o
  importa; existe só para garantir que nada dependa dele).

O banco SQLite e a pasta ``fotos/`` dos testes vivem num diretório
temporário próprio (nunca no ``instance/`` nem no ``fotos/`` do repo).
"""

import base64
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import sys
import tempfile
import time
import types
import urllib.parse
from datetime import datetime

import numpy as np
import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# ---------------------------------------------------------------------------
# Contexto corrente da requisição (o "request" do stub é um proxy para cá)
# ---------------------------------------------------------------------------
_CTX = {"client": None, "request": None, "app": None}


class _SessionDict(dict):
    """Dict de sessão com o atributo ``permanent`` do Flask real."""

    def __init__(self):
        super().__init__()
        self.permanent = False


class _Request:
    def __init__(self, method, path, args, form, files, remote_addr="127.0.0.1"):
        self.method = method
        self.path = path
        self.args = args
        self.form = form
        self.files = files
        self.remote_addr = remote_addr
        self.referrer = None
        # O Flask real expõe ``host_url`` (ex.: "http://localhost:5000/");
        # o ``is_safe_url`` do app precisa dele para comparar o netloc.
        self.host_url = "http://localhost/"
        query = urllib.parse.urlencode(args)
        self.url = path + ("?" + query if query else "")
        self.full_path = self.url


class _Proxy:
    """Proxy que delega tudo ao objeto corrente (request/session/app)."""

    def __init__(self, getter):
        object.__setattr__(self, "_getter", getter)

    def __getattr__(self, name):
        return getattr(self._getter(), name)

    def __setattr__(self, name, value):
        setattr(self._getter(), name, value)

    def __getitem__(self, key):
        return self._getter()[key]

    def __setitem__(self, key, value):
        self._getter()[key] = value

    def __delitem__(self, key):
        del self._getter()[key]

    def __contains__(self, key):
        return key in self._getter()

    def __repr__(self):
        return repr(self._getter())


def _current_request():
    if _CTX["request"] is None:
        raise RuntimeError("sem contexto de requisição ativo")
    return _CTX["request"]


def _current_session():
    if _CTX["client"] is None:
        raise RuntimeError("sem cliente ativo")
    return _CTX["client"].session


def _current_app():
    if _CTX["app"] is None:
        raise RuntimeError("sem app ativo")
    return _CTX["app"]


# ---------------------------------------------------------------------------
# Stub: flask
# ---------------------------------------------------------------------------
class _Response:
    def __init__(self, status_code=200, data=b"", headers=None):
        self.status_code = status_code
        self.data = data if isinstance(data, bytes) else str(data).encode()
        self.headers = dict(headers or {})

    @property
    def location(self):
        return self.headers.get("Location")


class _FileStorage:
    """Imita ``werkzeug.datastructures.FileStorage`` o bastante p/ os testes."""

    def __init__(self, stream, filename):
        self.stream = stream
        self.filename = filename

    def save(self, dst):
        # Guarda de path traversal (mesma regra do app): o destino tem
        # que estar dentro do diretório temporário dos testes.
        base = os.path.abspath(tempfile.gettempdir())
        resolvido = os.path.abspath(dst)
        if os.path.commonpath([resolvido, base]) != base:
            raise ValueError("Destino fora do diretório temporário.")
        self.stream.seek(0)
        with open(resolvido, "wb") as fh:
            fh.write(self.stream.read())


class _FailingSaveFile:
    """Upload cujo ``save()`` falha no meio — usado no re-teste F1."""

    def __init__(self, filename="foto.jpg"):
        self.filename = filename

    def save(self, dst):
        # Mesma guarda de path traversal do _FileStorage.
        base = os.path.abspath(tempfile.gettempdir())
        resolvido = os.path.abspath(dst)
        if os.path.commonpath([resolvido, base]) != base:
            raise ValueError("Destino fora do diretório temporário.")
        with open(resolvido, "wb") as fh:
            fh.write(b"parcial")
        raise OSError("falha simulada de escrita")


def _rule_to_regex(rule):
    def repl(match):
        kind, name = match.group(1), match.group(2)
        if kind == "int":
            return f"(?P<{name}>\\d+)"
        return f"(?P<{name}>[^/]+)"

    # Um único passe: o segundo padrão nunca vê o texto já substituído.
    pattern = re.sub(r"<(?:(int):)?(\w+)>", repl, rule)
    return re.compile("^" + pattern + "$")


class _TestClient:
    def __init__(self, app):
        self.app = app
        self.session = _SessionDict()
        self.flashes = []  # lista de (mensagem, categoria)
        self.last_template = None
        self.last_context = None

    def flashed_messages(self):
        return [msg for msg, _cat in self.flashes]

    def get(self, path, **kwargs):
        return self._request("GET", path)

    def post(self, path, data=None, **kwargs):
        return self._request("POST", path, data=data)

    def invoke_error_handler(self, code, error=None):
        """Chama um errorhandler registrado, com contexto de requisição."""
        handler = self.app.error_handlers.get(code)
        assert handler is not None, f"sem errorhandler para {code}"
        req = _Request("GET", "/acesso", {}, {}, {})
        _CTX.update(client=self, request=req, app=self.app)
        try:
            return handler(error or Exception("erro de teste"))
        finally:
            _CTX.update(client=None, request=None, app=None)

    def _request(self, method, path, data=None):
        parsed = urllib.parse.urlsplit(path)
        query = urllib.parse.parse_qs(parsed.query)
        args = {k: v[0] for k, v in query.items()}
        form, files = {}, {}
        for key, value in (data or {}).items():
            if isinstance(value, tuple):
                stream, filename = value
                files[key] = _FileStorage(stream, filename)
            elif hasattr(value, "filename") and hasattr(value, "save"):
                files[key] = value
            else:
                form[key] = value
        req = _Request(method, parsed.path, args, form, files)
        _CTX.update(client=self, request=req, app=self.app)
        try:
            for func in self.app.before_request_funcs:
                func()
            for rule, methods, func, _endpoint in self.app.routes:
                match = _rule_to_regex(rule).match(parsed.path)
                if match and method in methods:
                    kwargs = {
                        k: int(v) if v.isdigit() else v
                        for k, v in match.groupdict().items()
                    }
                    resposta = func(**kwargs)
                    for after in self.app.after_request_funcs:
                        resposta = after(resposta)
                    return resposta
            return _Response(404, b"Not Found")
        finally:
            _CTX.update(client=None, request=None, app=None)


class _WSGIMarker:
    """Marcador do ``wsgi_app`` original (antes de um eventual ProxyFix)."""

    def __init__(self, app):
        self.app = app


class _Flask:
    def __init__(self, name):
        self.name = name
        self.config = {}
        self.routes = []  # (rule, methods, func, endpoint)
        self.before_request_funcs = []
        self.after_request_funcs = []
        self.error_handlers = {}
        self.secret_key = None
        self.logger = logging.getLogger(name)
        self.wsgi_app = _WSGIMarker(self)

    def route(self, rule, **options):
        methods = options.get("methods", ["GET"])

        def decorator(func):
            self.routes.append((rule, methods, func, func.__name__))
            return func

        return decorator

    def before_request(self, func):
        self.before_request_funcs.append(func)
        return func

    def after_request(self, func):
        self.after_request_funcs.append(func)
        return func

    def errorhandler(self, code):
        def decorator(func):
            self.error_handlers[code] = func
            return func

        return decorator

    def test_client(self):
        return _TestClient(self)


def _url_for(endpoint, **values):
    if endpoint == "static":
        return "/static/" + values.get("filename", "")
    app = _current_app()
    for rule, _methods, _func, name in app.routes:
        if name == endpoint:
            path = rule
            leftovers = {}
            for key, value in values.items():
                placeholder_int = f"<int:{key}>"
                placeholder = f"<{key}>"
                if placeholder_int in path:
                    path = path.replace(placeholder_int, str(value))
                elif placeholder in path:
                    path = path.replace(placeholder, str(value))
                else:
                    leftovers[key] = value
            if leftovers:
                path += "?" + urllib.parse.urlencode(leftovers)
            return path
    raise KeyError(f"endpoint desconhecido: {endpoint}")


def _redirect(location, code=302):
    return _Response(code, b"", {"Location": location})


def _render_template(name, **context):
    client = _CTX["client"]
    if client is not None:
        client.last_template = name
        client.last_context = dict(context)
    return _Response(200, f"<!-- template: {name} -->".encode())


def _jsonify(payload):
    return _Response(
        200, json.dumps(payload).encode(), {"Content-Type": "application/json"}
    )


def _flash(message, category="message"):
    if _CTX["client"] is not None:
        _CTX["client"].flashes.append((message, category))


def _has_request_context():
    return _CTX["request"] is not None


def _build_flask_module():
    mod = types.ModuleType("flask")
    mod.Flask = _Flask
    mod.request = _Proxy(_current_request)
    mod.session = _Proxy(_current_session)
    mod.current_app = _Proxy(_current_app)
    mod.flash = _flash
    mod.redirect = _redirect
    mod.render_template = _render_template
    mod.url_for = _url_for
    mod.jsonify = _jsonify
    mod.has_request_context = _has_request_context
    mod.abort = lambda code: (_ for _ in ()).throw(RuntimeError(f"abort {code}"))
    return mod


# ---------------------------------------------------------------------------
# Stub: flask_wtf
# ---------------------------------------------------------------------------
def _build_flask_wtf_module():
    mod = types.ModuleType("flask_wtf")

    class CSRFProtect:
        """No-op: o comportamento real do CSRF não é exercitado aqui."""

        def __init__(self, app=None):
            if app is not None:
                self.init_app(app)

        def init_app(self, app):
            return None

    mod.CSRFProtect = CSRFProtect
    return mod


# ---------------------------------------------------------------------------
# Stub: flask_talisman (P1)
# ---------------------------------------------------------------------------
def _build_flask_talisman_module():
    mod = types.ModuleType("flask_talisman")

    class Talisman:
        """No-op que registra a configuração no app, para os testes
        inspecionarem a CSP. Os headers reais só existem no Flask real."""

        def __init__(self, app=None, **kwargs):
            self.config = dict(kwargs)
            if app is not None:
                self.init_app(app)

        def init_app(self, app):
            app.talisman_config = self.config
            return None

    mod.Talisman = Talisman
    return mod


# ---------------------------------------------------------------------------
# Stub: flask_limiter + flask_limiter.util (P1)
# ---------------------------------------------------------------------------
def _build_flask_limiter_modules():
    pkg = types.ModuleType("flask_limiter")
    pkg.__path__ = []

    class Limiter:
        """No-op que registra limites e storage_uri no app. A imposição
        real do rate limiting só existe com o Flask-Limiter real."""

        def __init__(self, key_func=None, *, app=None, default_limits=None,
                     storage_uri=None, strategy=None, **kwargs):
            self.key_func = key_func
            self.default_limits = list(default_limits or [])
            self.storage_uri = storage_uri
            self.strategy = strategy
            self.limits = []  # (valor, kwargs) de cada @limiter.limit
            if app is not None:
                self.init_app(app)

        def init_app(self, app):
            app.limiter = self
            app.config["RATELIMIT_STORAGE_URI"] = self.storage_uri

        def limit(self, limit_value, **kwargs):
            def decorator(func):
                self.limits.append((limit_value, kwargs))
                return func

            return decorator

        def exempt(self, obj=None, **kwargs):
            if obj is None:
                return lambda func: func
            return obj

    pkg.Limiter = Limiter
    util = types.ModuleType("flask_limiter.util")
    util.get_remote_address = lambda: _current_request().remote_addr
    sys.modules["flask_limiter"] = pkg
    sys.modules["flask_limiter.util"] = util
    return Limiter


# ---------------------------------------------------------------------------
# Stub: limits (+ limits.storage.base) — só a base de Storage (P1)
# ---------------------------------------------------------------------------
def _build_limits_modules():
    """O ``limiter_storage.py`` real importa ``limits.storage.base``; o
    stub expõe só a classe base, o bastante para o módulo real rodar nos
    testes (o SQLite é stdlib e o comportamento é testado de verdade)."""
    pkg = types.ModuleType("limits")
    pkg.__path__ = []
    storage_pkg = types.ModuleType("limits.storage")
    storage_pkg.__path__ = []
    base = types.ModuleType("limits.storage.base")

    class Storage:
        STORAGE_SCHEME = None

        def __init__(self, uri=None, wrap_exceptions=False, **options):
            self.wrap_exceptions = wrap_exceptions

    base.Storage = Storage
    sys.modules["limits"] = pkg
    sys.modules["limits.storage"] = storage_pkg
    sys.modules["limits.storage.base"] = base
    return Storage


# ---------------------------------------------------------------------------
# Stub: pyotp (P1) — TOTP real (RFC 6238, SHA1, 30 s, 6 dígitos)
# ---------------------------------------------------------------------------
def _build_pyotp_module():
    import struct

    mod = types.ModuleType("pyotp")

    class TOTP:
        def __init__(self, secret, digits=6, digest=None, interval=30):
            self.secret = secret
            self.digits = digits
            self.digest = digest or hashlib.sha1
            self.interval = interval

        def _code(self, for_time):
            key = base64.b32decode(self.secret, casefold=True)
            counter = int(for_time // self.interval)
            msg = struct.pack(">Q", counter)
            digest = hmac.new(key, msg, self.digest).digest()
            offset = digest[-1] & 0x0F
            code = (
                struct.unpack(">I", digest[offset : offset + 4])[0]
                & 0x7FFFFFFF
            ) % (10**self.digits)
            return str(code).zfill(self.digits)

        def now(self):
            return self._code(time.time())

        def verify(self, code, valid_window=0):
            code = str(code).strip()
            agora = time.time()
            for deslocamento in range(-valid_window, valid_window + 1):
                if hmac.compare_digest(
                    self._code(agora + deslocamento * self.interval), code
                ):
                    return True
            return False

        def provisioning_uri(self, name, issuer_name=None):
            uri = (
                "otpauth://totp/"
                f"{urllib.parse.quote(name)}?secret={self.secret}"
            )
            if issuer_name:
                uri += f"&issuer={urllib.parse.quote(issuer_name)}"
            return uri

    def random_base32(length=32):
        return (
            base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
        )[:length]

    mod.TOTP = TOTP
    mod.random_base32 = random_base32
    return mod


# ---------------------------------------------------------------------------
# Stub: decouple
# ---------------------------------------------------------------------------
def _decouple_config(key, default=None, cast=None):
    value = os.environ.get(key, default)
    if value is None:
        return None
    if cast is bool:
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if cast is int:
        return int(value)
    return value


def _build_decouple_module():
    mod = types.ModuleType("decouple")
    mod.config = _decouple_config
    return mod


# ---------------------------------------------------------------------------
# Stub: jwt (PyJWT) — HS256 real
# ---------------------------------------------------------------------------
class _PyJWTError(Exception):
    pass


class _InvalidTokenError(_PyJWTError):
    pass


class _ExpiredSignatureError(_InvalidTokenError):
    pass


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _jwt_encode(payload, key, algorithm="HS256"):
    payload = {
        k: (int(v.timestamp()) if isinstance(v, datetime) else v)
        for k, v in payload.items()
    }
    header = {"alg": algorithm, "typ": "JWT"}
    head = _b64e(json.dumps(header, separators=(",", ":")).encode())
    body = _b64e(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(key.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64e(sig)}"


def _jwt_decode(token, key, algorithms=None):
    parts = token.split(".")
    if len(parts) != 3:
        raise _InvalidTokenError("token inválido")
    head, body, sig = parts
    expected = hmac.new(key.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(_b64e(expected), sig):
        raise _InvalidTokenError("assinatura inválida")
    payload = json.loads(_b64d(body))
    if "exp" in payload and payload["exp"] < time.time():
        raise _ExpiredSignatureError("token expirado")
    return payload


def _build_jwt_module():
    mod = types.ModuleType("jwt")
    mod.encode = _jwt_encode
    mod.decode = _jwt_decode
    mod.PyJWTError = _PyJWTError
    mod.InvalidTokenError = _InvalidTokenError
    mod.ExpiredSignatureError = _ExpiredSignatureError
    return mod


# ---------------------------------------------------------------------------
# Stub: werkzeug (+ security, + middleware.proxy_fix)
# ---------------------------------------------------------------------------
def _generate_password_hash(password, method="scrypt", salt_length=16):
    salt = secrets.token_hex(salt_length)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 1000).hex()
    return f"pbkdf2:sha256:1000${salt}${digest}"


def _check_password_hash(pwhash, password):
    """Devolve False p/ hash malformado; registra cada chamada em ``_calls``."""
    _check_password_hash._calls.append((pwhash, password))
    try:
        method, salt, digest = pwhash.split("$")
        iters = int(method.split(":")[2])
    except (ValueError, AttributeError, IndexError):
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iters).hex()
    return hmac.compare_digest(calc, digest)


_check_password_hash._calls = []


def _build_werkzeug_modules():
    pkg = types.ModuleType("werkzeug")
    pkg.__path__ = []
    security = types.ModuleType("werkzeug.security")
    security.generate_password_hash = _generate_password_hash
    security.check_password_hash = _check_password_hash
    security._calls = _check_password_hash._calls
    middleware = types.ModuleType("werkzeug.middleware")
    middleware.__path__ = []
    proxy_fix = types.ModuleType("werkzeug.middleware.proxy_fix")

    class ProxyFix:
        def __init__(self, app, x_for=1, x_proto=1, x_host=0, x_port=0, x_prefix=0):
            self.app = app
            self.x_for = x_for
            self.x_proto = x_proto

        def __call__(self, environ, start_response):
            return self.app(environ, start_response)

    proxy_fix.ProxyFix = ProxyFix
    sys.modules["werkzeug"] = pkg
    sys.modules["werkzeug.security"] = security
    sys.modules["werkzeug.middleware"] = middleware
    sys.modules["werkzeug.middleware.proxy_fix"] = proxy_fix
    return ProxyFix


# ---------------------------------------------------------------------------
# Stub: face_recognition (+ dlib vazio)
# ---------------------------------------------------------------------------
def _build_face_recognition_module():
    mod = types.ModuleType("face_recognition")
    # Cenário controlado pelos testes:
    mod.face_count = 1  # quantos rostos face_encodings() devolve
    mod.encoding = [0.1] * 128  # o encoding devolvido (lista de 128 floats)

    def load_image_file(path):
        return path

    def face_encodings(image, *args, **kwargs):
        return [np.array(mod.encoding, dtype=float)] * mod.face_count

    def compare_faces(known, candidate, tolerance=0.6):
        return [
            bool(np.linalg.norm(np.array(k) - np.array(candidate)) <= tolerance)
            for k in known
        ]

    mod.load_image_file = load_image_file
    mod.face_encodings = face_encodings
    mod.compare_faces = compare_faces
    return mod


sys.modules["flask"] = _build_flask_module()
sys.modules["flask_wtf"] = _build_flask_wtf_module()
sys.modules["flask_talisman"] = _build_flask_talisman_module()
_build_flask_limiter_modules()
_build_limits_modules()
sys.modules["pyotp"] = _build_pyotp_module()
sys.modules["decouple"] = _build_decouple_module()
sys.modules["jwt"] = _build_jwt_module()
ProxyFix = _build_werkzeug_modules()
sys.modules["face_recognition"] = _build_face_recognition_module()
sys.modules["dlib"] = types.ModuleType("dlib")

# ---------------------------------------------------------------------------
# Variáveis de ambiente de teste (definidas ANTES de importar o app, pois
# app.py chama create_app() no import e lê SECRET_KEY/JWT_SECRET_KEY)
# ---------------------------------------------------------------------------
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin123"
ADMIN_PASSWORD_HASH = _generate_password_hash(ADMIN_PASSWORD)
os.environ.setdefault("SECRET_KEY", "chave-de-teste-" + "x" * 32)
os.environ.setdefault("JWT_SECRET_KEY", "jwt-de-teste-" + "y" * 32)
os.environ.setdefault("ADMIN_USERNAME", ADMIN_USERNAME)
os.environ.setdefault("ADMIN_PASSWORD_HASH", ADMIN_PASSWORD_HASH)
# Chave de cifra da biometria (B4/B7): só de teste, 32 bytes em base64url.
os.environ.setdefault("BIOMETRIC_ENCRYPTION_KEY", "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=")

# ---------------------------------------------------------------------------
# Isolamento: banco SQLite e fotos/ dos testes vivem em /tmp próprio
# ---------------------------------------------------------------------------
_TEST_DIR = tempfile.mkdtemp(prefix="srf-test-")
TEST_FOTOS_DIR = os.path.join(_TEST_DIR, "fotos")
TEST_DB_DIR = os.path.join(_TEST_DIR, "instance")
os.makedirs(TEST_FOTOS_DIR, exist_ok=True)
os.makedirs(TEST_DB_DIR, exist_ok=True)

import models  # noqa: E402

models.INSTANCE_DIR = TEST_DB_DIR
models.DB_PATH = os.path.join(TEST_DB_DIR, "banco_de_dados.db")

import app as app_module  # noqa: E402
import face_recognition  # noqa: E402  (o stub, via sys.modules)
import routes as routes_module  # noqa: E402
import utils as utils_module  # noqa: E402
import werkzeug.security as werkzeug_security  # noqa: E402  (o stub)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture()
def fotos_dir():
    return TEST_FOTOS_DIR


@pytest.fixture()
def client(monkeypatch):
    """App novo + cliente de teste, com DB e fotos/ limpos a cada teste."""
    monkeypatch.setenv("SECRET_KEY", "chave-de-teste-" + "x" * 32)
    monkeypatch.setenv("JWT_SECRET_KEY", "jwt-de-teste-" + "y" * 32)
    monkeypatch.setenv("ADMIN_USERNAME", ADMIN_USERNAME)
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", ADMIN_PASSWORD_HASH)
    monkeypatch.setenv("BIOMETRIC_ENCRYPTION_KEY", "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=")
    models._chave_biometrica_cache = None
    monkeypatch.delenv("TRUSTED_PROXIES", raising=False)
    # P1: por padrão o MFA fica DESLIGADO nos testes (segredo ausente);
    # os testes de MFA ligam-no com monkeypatch.setenv. O storage do
    # Limiter aponta para um arquivo temporário (nunca o instance/ do repo).
    monkeypatch.delenv("ADMIN_TOTP_SECRET", raising=False)
    # Harness é desenvolvimento sinalizado: sem isso o login admin é
    # recusado por falta de MFA (fail-closed). Testes de MFA ligam o
    # segredo; o teste do fail-closed desliga esta flag.
    monkeypatch.setenv("MODO_DESENVOLVIMENTO_SEM_MFA", "true")
    monkeypatch.setenv(
        "RATELIMIT_STORAGE_URI",
        "sqlite://" + os.path.join(_TEST_DIR, "limiter.db"),
    )

    db_path = models.DB_PATH
    if os.path.exists(db_path):
        os.remove(db_path)
    for name in os.listdir(TEST_FOTOS_DIR):
        os.remove(os.path.join(TEST_FOTOS_DIR, name))

    routes_module._tentativas_login.clear()
    app_module._ultima_limpeza = 0.0
    werkzeug_security._calls.clear()
    face_recognition.face_count = 1
    face_recognition.encoding = [0.1] * 128

    app = app_module.create_app()
    app.config["UPLOAD_FOLDER"] = TEST_FOTOS_DIR
    return app.test_client()


@pytest.fixture()
def app_client(client):
    """Alias legível quando o teste precisa do app além do cliente."""
    return client


# ---------------------------------------------------------------------------
# Helpers de teste
# ---------------------------------------------------------------------------
def make_image_bytes(width=400, height=200, color="red", fmt="PNG"):
    """Bytes de uma imagem válida (PIL real)."""
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (width, height), color).save(buf, fmt)
    return buf.getvalue()


def make_invalid_image_bytes():
    return b"isto nao e uma imagem, so texto"


def fotos_vazias():
    return os.listdir(TEST_FOTOS_DIR) == []


def cadastrar(client, nome="Maria Silva", imagem=None, filename="foto.png"):
    """POST /cadastro autenticado como admin, com consentimento registrado."""
    if imagem is None:
        imagem = make_image_bytes()
    login_admin(client)
    return client.post(
        "/cadastro",
        data={
            "nome": nome,
            "foto": (io.BytesIO(imagem), filename),
            "consentimento": "aceito",
        },
    )


def login_admin(client, username=ADMIN_USERNAME, password=None):
    """POST /admin_login; devolve a resposta."""
    if password is None:
        # Sem default no argumento: senha de teste nunca é um valor
        # padrão de parâmetro (regra Semgrep hardcoded-password).
        password = ADMIN_PASSWORD
    return client.post(
        "/admin_login", data={"username": username, "password": password}
    )


def contar_usuarios():
    with models.get_db_connection() as conn:
        return conn.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0]


def contar_logs():
    with models.get_db_connection() as conn:
        return conn.execute("SELECT COUNT(*) FROM logs_acesso").fetchone()[0]


def listar_logs():
    with models.get_db_connection() as conn:
        return conn.execute("SELECT * FROM logs_acesso").fetchall()
