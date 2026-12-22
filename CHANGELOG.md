# Changelog — Sistema de Reconhecimento Facial

## [Não lançado]

### Segurança (2026-12-22)
- CVE-2026-137940 do Pillow 13.0.0 (sem versão corrigida publicada):
  exceção E2 registrada em `docs/THREAT-MODEL.md` com prova de
  código inalcançável, `validar_imagem` passou a conferir o formato
  real pelo conteúdo (só PNG/JPEG, TIFF renomeado é rejeitado) e o
  `pip-audit` do CI ignora só este CVE até sair a correção.

### Corrigido (ESP-17, 2026-12-21)
- `static/css/style.css` de 1.054 linhas fatiado em
  `style-estrutura.css` (579 linhas) e `style-componentes.css`
  (475 linhas), abaixo do teto de 800. A entrada importa as fatias na
  ordem original da cascata, com concatenação idêntica ao arquivo
  anterior, budget de performance verde e teto travado em
  `tests/test_css_monolito.py`.


### Adicionado
- Elevações ESP-01–21 aplicadas (2026-12-18): molde universal de especialistas, catálogo de boas práticas por disciplina, release fechada com SBOM/atestação, acessibilidade de teclado e transversal de repositório.

Formato inspirado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).
Versões: P0 = fundação (2026-12-05), P1 = este lançamento (2026-12-06).

## [1.2.1] — 2026-12-18 (ESP-04)

### Corrigido
- Handler inline `onsubmit` da remoção de usuário (bloqueado pela CSP
  `script-src 'self'`, confirmação não aparecia) substituído por
  `data-confirm` + `addEventListener` em `static/js/script.js`; teste de
  regressão proíbe handler inline nos templates. CSP por header
  (Flask-Talisman) confirmada restritiva.

## [1.2.0] — 2026-12-16 (elevacao Frente A)

### Adicionado
- Anti-replay: dHash da foto de cadastro; mesma foto nao autentica.
- Coverage gate no CI (limiar 90%, stdlib) e camadas da matriz
  (property/mutacao/performance/carga/a11y estatica/snapshot/
  migracao/backup-restore) em tests/test_elevacao_2026_12_16.py.
- Acessibilidade: checkbox de consentimento com id/aria-describedby.

### Removido (higiene comprovada)
- `innerHTML` do script.js (substituido por createElement/textContent).

## [1.1.0] — 2026-12-06 (P1)

### Adicionado

- **Dockerfile** multi-stage (builder com CMake + C++ para o dlib;
  runtime não-root `facial`, uid 10001; gunicorn com 2 workers;
  HEALTHCHECK no `/health`) + `.dockerignore` — ver `Dockerfile`.
- **Trivy no CI** (varredura da imagem Docker; falha com HIGH/CRITICAL
  corrigível) e **SBOM CycloneDX como artefato de CI** (job `sbom`,
  não falha por vulnerabilidade) — igual ao trading.
- **CSP / security headers** com Flask-Talisman (CSP com `default-src
  'self'`, `frame-ancestors 'none'`; `force_https` por env).
- **Flask-Limiter com backend persistente em SQLite**
  (`limiter_storage.py`, esquema `sqlite` próprio — o `limits` só traz
  memory/Redis/Memcached/MongoDB): o bloqueio de login sobrevive a
  reinícios e vale para os 2 workers. Limites: 5/min no login admin,
  20/min em cadastro/acesso, 30/min na remoção, padrão 200/dia e
  50/h por rota. O contador em memória segue como segunda camada.
- **Endpoint de health-check** `GET /health` → `{"status": "ok"}`
  (sem autenticação, fora do rate limiting).
- **Logs estruturados em JSON** (uma linha por evento; log de acesso
  com método, caminho, status e duração em ms) — nível por `LOG_LEVEL`.
- **MFA TOTP para o admin** (`pyotp`, código de 6 dígitos, janela de
  30 s): com `ADMIN_TOTP_SECRET` no `.env`, o login tem duas etapas
  (`/admin_login` → `/admin_mfa`); sem ele, o login segue direto com
  aviso no log. Guia em `docs/mfa-admin.md`.
- **Modelo de ameaça biométrico** (`docs/threat-model.md`, STRIDE) e
  **política de privacidade LGPD** (`docs/privacidade-lgpd.md`, arts.
  5, 11, 18 — com prazos de retenção/exclusão).
- **Política de retenção/exclusão**: logs de acesso por 180 dias
  (`models.py: RETENCAO_LOGS_DIAS`, `purgar_logs_antigos()` na
  limpeza periódica); encodings excluídos imediatamente na remoção
  do usuário; uploads temporários por no máximo 1 h.
- **Acessibilidade nos templates**: `autocomplete` (name, username,
  current-password, one-time-code), `th scope="col"` + `<caption>`
  nas tabelas, `aria-label` no botão de remover, `role="alert"` nas
  mensagens, landmark `<main>` + link "Pular para o conteúdo".
- **tokens.css** compartilhado (byte-idêntico ao do meu-portfolio e
  do site-lafaiat, blob `caf19e3`) + **ícones Lucide (ISC) em SVG
  inline** nos templates + **Pico.css v2.1.1 (MIT, classless) vendido
  localmente** em `static/css/pico.min.css` para as páginas do admin
  (nada de CDN externo).
- `CONTRIBUTING.md` e este `CHANGELOG.md`.
- 24 testes novos (`tests/test_p1.py`): saúde, CSP, Limiter, MFA,
  retenção, storage SQLite, a11y, tokens/Pico/Lucide, Dockerfile/CI.

### Alterado

- `requirements.txt`: Flask-Talisman 1.1.0, Flask-Limiter 4.1.1,
  limits 5.8.0, pyotp 2.12.4, gunicorn 27.0.1 (todos pinados).
- `.env.example`: novas variáveis (`ADMIN_TOTP_SECRET`,
  `TALISMAN_FORCE_HTTPS`, `LOG_LEVEL`, `RATELIMIT_STORAGE_URI`).
- `README.md` e `docs/architecture.md`: documentam o P1 (Docker,
  Limiter persistente, MFA, retenção).
- `tests/conftest.py`: stubs de `flask_talisman`, `flask_limiter`,
  `pyotp` e `limits.storage.base` + `jsonify`/`after_request` no
  stub do Flask.

### Corrigido

- Semgrep no CI: o teste de byte-identidade do `tokens.css` usava
  SHA-1 (regra `insecure-hash-algorithm-sha1`); agora usa SHA-256.
- Build Docker: o `pip install` do dlib falhava em ~50 s porque o
  ambiente isolado de build instalava o cmake 4.x do PyPI e o
  pybind11 antigo do dlib 19.24.2 exige `cmake_minimum_required < 3.5`
  (removido no CMake 4.x). O Dockerfile agora usa
  `--no-build-isolation` com o cmake 3.25.1 do apt (CI run 47642707207).
- Trivy: 38 CVEs HIGH/CRITICAL no Pillow 10.4.0 (4 CRITICAL, ex.
  CVE-2026-112393, CVE-2026-112900 — RCE via Ghostscript; o app
  processa uploads de imagem não confiáveis, então o risco é direto).
  Pillow atualizado para 13.0.0 (versão com as 38 correções). O upgrade
  foi VALIDADO de verdade, não só pelos testes stub (o PR Dependabot #8
  estava proibido por isso): smoke com dlib + face_recognition reais e
  foto real de rosto — detecção, encoding de 128 floats, cadastro e
  acesso com match, tudo OK com Pillow 13.0.0.
- Import do face_recognition quebrado em venv novo (bug latente, fora
  do Pillow): o face-recognition-models 0.3.0 importa pkg_resources,
  removido no setuptools 82 — com setuptools 84, o app nem sobe
  (nem no Docker). setuptools pinado em 81.0.0 (última versão COM
  pkg_resources; o 80.9.0 inicial vendorava jaraco.context 5.3.0 e
  wheel 0.45.1 vulneráveis — CVE-2026-23949 e CVE-2026-24049, 2 HIGH
  no Trivy; o 81.0.0 vendora 6.1.0 e 0.46.3, corrigidas). wheel com
  piso >=0.46.2 no requirements.txt. O 81.0.0 emite um aviso de
  deprecação do pkg_resources no log — só aviso, não erro.

## [1.0.0] — 2026-12-05 (P0 — fundação)

Estado anterior, verificado pela auditoria de 2026-12-06 §4:

- Fundação: CI (pytest, Bandit, Semgrep, CodeQL, Gitleaks com
  `fetch-depth: 0`), Dependabot, `SECURITY.md`, `docs/architecture.md`.
- Segurança: CSRF ativo, senha do admin por hash (fail-closed),
  comparação em tempo constante + hash dummy (F8), rotação de sessão
  no login (F7), proteção contra open redirect, `ProxyFix` opcional,
  validação de imagem (50 MP contra bomba de descompressão), handler
  413, `hmac.compare_digest`, sem `eval`.
- Correções F1–F11 da reformulação (ver `docs/architecture.md`).
- Histórico purgado de segredos (3 marcadores `***REMOVED***`).
- Testes: 43 de fumaça + 35 de re-teste (78 funções).
