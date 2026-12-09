# sistema-reconhecimento-facial — imagem do app (multi-stage, sem root, base fixada)
#
# Build:
#   docker build -t sistema-reconhecimento-facial .
# Execução (o .env NÃO vai para a imagem — monte-o em runtime):
#   docker run --rm -p 5001:5001 --env-file .env sistema-reconhecimento-facial
#   # com persistência dos cadastros e dos contadores do rate limiting:
#   docker run --rm -p 5001:5001 --env-file .env \
#     -v facial-instance:/app/instance sistema-reconhecimento-facial
# Varredura de vulnerabilidades (ver .github/workflows/ci.yml, job trivy):
#   trivy image --severity HIGH,CRITICAL --ignore-unfixed sistema-reconhecimento-facial
#
# Notas de segurança:
# - Base fixada por tag E digest (python:3.12.16-slim-bookworm), igual ao
#   trading: builds reproduzíveis; um digest diferente falha em vez de
#   trocar a base silenciosamente. Como o digest envelhece, o stage final
#   roda `apt-get upgrade` (security updates do bookworm) e atualiza
#   setuptools/wheel da base — sem isso o scan Trivy falha.
# - O app roda como usuário não-root (`facial`, uid 10001), via gunicorn
#   (2 workers, bind 0.0.0.0:5001). O dev local continua com `python app.py`.
# - O dlib (face_recognition) exige CMake + compilador C++: o build dele
#   acontece no stage builder (pode levar 10-20 min se não houver wheel
#   para a plataforma). Sem os pacotes de build, o pip falha ao compilar
#   o dlib 19.24.9 a partir do fonte. O build usa --no-build-isolation
#   (ver o comentário no stage builder): o cmake 4.x do PyPI quebra o
#   pybind11 antigo do dlib; usa-se o cmake 3.25.1 do apt.
# - O SBOM do pip (`pip/_vendor/bom.cdx.json`) é removido no build: o pip
#   26.x lista ali o setuptools 70.3.0 (dependência de build do próprio
#   pip) e o Trivy o interpreta como pacote instalado — falso positivo
#   CVE-2025-47273 (mesmo caso do trading; ver o comentário lá).
# - Nenhum segredo vai para a imagem: .env, instance/ e fotos/ estão no
#   .dockerignore; as chaves entram por --env-file em runtime.
# - O SQLite do app (instance/banco_de_dados.db) e o do Limiter
#   (instance/limiter.db) são criados em runtime, em /app/instance.
#   Sem volume, os cadastros se perdem quando o container morre.
# - HEALTHCHECK usa o /health (JSON {"status": "ok"}).

# ---------------------------------------------------------------------------
# Stage 1 — builder: instala as dependências num venv isolado.
# ---------------------------------------------------------------------------
FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

# Ferramentas de build do dlib (só neste stage; não vão para a imagem
# final). libopenblas/liblapack: o dlib usa BLAS/LAPACK quando presentes.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential cmake libopenblas-dev liblapack-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements.lock requirements-bootstrap.txt .
# Remove o SBOM do pip (`pip/_vendor/bom.cdx.json`, CycloneDX): o pip
# 26.x lista ali o setuptools 70.3.0 (dependência de build do próprio
# pip), e o Trivy interpreta esse SBOM como pacotes instalados —
# falso positivo CVE-2025-47273 (nenhum setuptools 70.3.0 existe na
# imagem: o venv tem 81.0.0, pinado — ver requirements.txt — e a base
# 84.2.1 ou superior; verificado no trading).
#
# setuptools==81.0.0 (pinado — não atualizar para 82+): o
# face-recognition-models 0.3.0 importa pkg_resources, removido no
# setuptools 82; 81.0.0 é a última versão com pkg_resources. Com
# setuptools 84, `import face_recognition` falha e o app não sobe. O
# 81.0.0 também vendora jaraco.context 6.1.0 e wheel 0.46.3 (o 80.9.0
# vendorava 5.3.0/0.45.1, com CVE-2026-23949 e CVE-2026-24049 — Trivy
# 2026-12-06). O pin também está no requirements.txt (dependência de
# runtime); aqui ele garante que o dlib já compile com 81.0.0.
# O bootstrap (pip/setuptools/wheel) vai por requirements-bootstrap.txt
# COM hashes (--require-hashes): o `pip install` sem hash mantinha abertos
# os alertas PinnedDependencies #27 (aqui) e #16 (runtime) do Scorecard.
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r requirements-bootstrap.txt \
    && /opt/venv/bin/pip install --no-build-isolation --require-hashes -r requirements.lock \
    && rm -f /opt/venv/lib/python3.12/site-packages/pip/_vendor/bom.cdx.json

# ---------------------------------------------------------------------------
# Stage 2 — runtime: só o venv pronto + o código do app.
# ---------------------------------------------------------------------------
FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /app

# Atualiza os pacotes Debian da base (a imagem fixada por digest traz
# versões com CVEs HIGH/CRITICAL já corrigidos no bookworm-security) e as
# cópias de pip/setuptools/wheel da imagem base. Remove ainda o SBOM do pip
# da base (ver comentário no stage builder). Tudo como root, antes do
# USER facial. O bootstrap vai por requirements-bootstrap.txt COM hashes
# (--require-hashes): sem hash, o Scorecard mantinha aberto o alerta
# PinnedDependencies #16.
COPY requirements-bootstrap.txt /tmp/requirements-bootstrap.txt
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --require-hashes -r /tmp/requirements-bootstrap.txt \
    && rm -f /usr/local/lib/python3.12/site-packages/pip/_vendor/bom.cdx.json

# Usuário não-root (uid fixo, sem shell de login).
RUN groupadd --system --gid 10001 facial \
    && useradd --system --uid 10001 --gid facial --no-log-init \
       --home-dir /app --shell /usr/sbin/nologin facial \
    && mkdir -p /app/instance /app/fotos \
    && chown -R facial:facial /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=facial:facial app.py models.py routes.py utils.py limiter_storage.py ./
COPY --chown=facial:facial templates/ ./templates/
COPY --chown=facial:facial static/ ./static/
COPY --chown=facial:facial .env.example ./

USER facial

EXPOSE 5001

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5001/health')"

CMD ["gunicorn", "--bind", "0.0.0.0:5001", "--workers", "2", "--timeout", "120", "--graceful-timeout", "30", "app:app"]
