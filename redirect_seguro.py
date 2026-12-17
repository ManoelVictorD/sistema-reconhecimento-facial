"""Redirect pós-login seguro: allowlist de rotas internas (open redirect).

Extraído de routes.py no fechamento 17/12/2026 (A107: monolito >800
linhas) sem mudança de comportamento; routes.py reexporta os nomes.
"""

from urllib.parse import urlparse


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
