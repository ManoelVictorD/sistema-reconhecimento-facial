#!/usr/bin/env python3
"""Renderiza as paginas reais (templates Jinja2) para o QA visual.

Auditoria quintupla 17/12/2026 (A84/A94/A95/A96): o axe, o console
zero e os screenshots rodam sobre o HTML que os templates de
producao geram, com dados 100% ficticios (nenhum dado pessoal ou
biometrico real — LGPD). O Flask nao e necessario aqui: url_for,
csrf_token, get_flashed_messages e request sao substituidos por
stubs deterministicos; o comportamento do servidor continua
coberto pela suite pytest (tests/conftest.py).

Saida: qa-dist/ (gitignored) com as paginas + copia de static/.
Variantes de estado: acesso-erro (flash de erro), logs-vazio e
usuarios-vazio (estado vazio), dashboard com nome ficticio.
"""
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "qa-dist")


def url_for(endpoint, **kwargs):
    if endpoint == "static":
        return "/static/" + kwargs["filename"]
    return "/" + endpoint.replace("_", "-") + ".html"


class _Args(dict):
    def get(self, key, default=None):
        return super().get(key, default)


class _Request:
    args = _Args()


def render_all(out=OUT):
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    # Uso direto do Jinja2 justificado: script de QA offline, so
    # templates do proprio repo, autoescape ligado e dados ficticios;
    # o servidor usa Flask render_template (routes.py).
    env = Environment(  # nosemgrep: python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2
        loader=FileSystemLoader(os.path.join(ROOT, "templates")),
        autoescape=select_autoescape(["html"]),
    )
    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(out)
    shutil.copytree(os.path.join(ROOT, "static"), os.path.join(out, "static"))

    def pagina(template, destino, mensagens=(), **ctx):
        html = env.get_template(template).render(
            url_for=url_for,
            csrf_token=lambda: "qa-token-ficticio",
            get_flashed_messages=lambda with_categories=False: list(mensagens),
            request=_Request(),
            **ctx,
        )
        with open(os.path.join(out, destino), "w", encoding="utf-8") as fh:
            fh.write(html)
        print(f"qa-dist/{destino} ({len(html)} bytes)")

    pagina("acesso.html", "acesso.html")
    pagina(
        "acesso.html",
        "acesso-erro.html",
        mensagens=[("error", "Rosto nao reconhecido. Tente novamente com boa iluminacao.")],
    )
    pagina("cadastro.html", "cadastro.html")
    pagina("admin_login.html", "admin-login.html")
    pagina("admin_mfa.html", "admin-mfa.html")
    pagina("dashboard.html", "dashboard.html", nome_usuario="Pessoa Fictícia (QA)")
    pagina("logs.html", "logs-vazio.html", logs=[], pagina=1, total_paginas=1)
    pagina("admin_usuarios.html", "usuarios-vazio.html", usuarios=[])
    return out


if __name__ == "__main__":
    render_all(sys.argv[1] if len(sys.argv) > 1 else OUT)
