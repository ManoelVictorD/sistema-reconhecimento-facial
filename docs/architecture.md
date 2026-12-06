# Arquitetura — Sistema de Reconhecimento Facial

Documento de arquitetura do projeto. Descreve o sistema **como ele é
hoje** (pós-auditoria de 2026-12-05); nada aqui é proposta futura —
as evoluções possíveis estão marcadas como tal na §5.

---

## 1. Casos de uso e restrições

### Casos de uso

| # | Caso de uso | Ator | Descrição |
|---|-------------|------|-----------|
| UC1 | Cadastrar usuário | Visitante | Envia nome + foto frontal; o sistema extrai o encoding facial (128 floats) e o grava no banco. |
| UC2 | Acessar por biometria | Usuário cadastrado | Envia uma foto; o sistema compara o encoding com os cadastrados e, havendo match, cria uma sessão de usuário e abre o dashboard. |
| UC3 | Login administrativo | Admin | Usuário + senha (hash via variável de ambiente); com `ADMIN_TOTP_SECRET`, pede o código TOTP de 6 dígitos (`/admin_mfa`); recebe um JWT de 30 min na sessão. |
| UC4 | Listar usuários | Admin | Vê id, nome e data de cadastro — **nunca** o encoding. |
| UC5 | Remover usuário | Admin | Apaga o cadastro (e, com ele, o encoding armazenado). |
| UC6 | Visualizar logs | Admin | Consulta `logs_acesso` com paginação (10 por página). |
| UC7 | Encerrar sessão | Usuário / Admin | Limpa sessão de usuário **e** token admin. |

### Restrições (reais, não aspiracionais)

- **Monólito Flask; 2 workers gunicorn no Docker**: o rate limiting do
  login é persistente em SQLite (`limiter_storage.py`, `instance/limiter.db`)
  e vale para os 2 workers; o contador em memória (`routes.py:
  _tentativas_login`) segue como segunda camada (bloqueio após 5 falhas).
  Rodando direto com `python app.py`, é processo único.
- **SQLite** (`instance/banco_de_dados.db`): um arquivo, um escritor
  por vez; adequado ao uso local/demonstração.
- **Upload de foto, não câmera ao vivo**: o reconhecimento é feito
  sobre um arquivo enviado por formulário (`multipart/form-data`).
  O README anterior afirmava "tempo real" — incorreto; o sistema é
  por upload.
- **Limites fixos (parâmetros de produto, não bugs)**: upload de 16 MB
  (`MAX_CONTENT_LENGTH`), tolerância de reconhecimento 0,6
  (`TOLERANCIA_RECONHECIMENTO`), sessão de 30 min, porta 5001,
  bind em `127.0.0.1`.
- **Dependência pesada**: `face_recognition`/`dlib` (modelo
  `dlib_face_recognition_resnet_model_v1.dat`) exige CMake + compilador
  C++; não é instalável de forma prática em CI — por isso os testes
  usam stubs (ver `tests/conftest.py`). E o `face_recognition_models`
  0.3.0 importa `pkg_resources`, removido no setuptools 82: o
  setuptools está pinado em 81.0.0 no `requirements.txt` (sem o pin,
  `import face_recognition` falha e o app não sobe).
- **Biometria é dado pessoal sensível (LGPD, art. 11)** — ver §4.3.
  Isso condiciona armazenamento, exposição e exclusão.

---

## 2. Visão geral (high-level design)

```
                    ┌──────────────────────────┐
                    │  Navegador                │
                    │  templates/*.html +       │
                    │  static/css + static/js   │
                    └────────────┬─────────────┘
                                 │ HTTP (formulários)
                    ┌────────────▼─────────────┐
                    │  app.py — create_app()   │
                    │  config, segredos (env), │
                    │  cookies, CSRF, ProxyFix │
                    │  opcional, limpeza de    │
                    │  uploads, handlers 413/404│
                    └────────────┬─────────────┘
                                 │
                    ┌────────────▼─────────────┐
                    │  routes.py               │
                    │  10 rotas: /, /cadastro, │
                    │  /acesso, /admin_login,  │
                    │  /admin_logout,          │
                    │  /listar_usuarios,       │
                    │  /remover_usuario/<id>,  │
                    │  /visualizar_logs,       │
                    │  /dashboard, /sair       │
                    └──────┬───────────┬───────┘
                           │           │
              ┌────────────▼───┐  ┌────▼──────────┐
              │  utils.py      │  │  models.py    │
              │  logs, validação│  │  SQLite:      │
              │  de imagem,    │  │  usuarios +   │
              │  resize, nomes │  │  logs_acesso  │
              │  UUID          │  └───────────────┘
              └──────┬─────────┘
                     │
              ┌──────▼─────────┐
              │  face_recognition│
              │  load_image_file │
              │  face_encodings  │
              │  compare_faces   │
              └──────────────────┘
```

- **Padrão**: aplicação Flask clássica com *application factory*
  (`create_app()` em `app.py`), rotas registradas por
  `register_routes(app)` (`routes.py`), persistência em `models.py` e
  utilitários em `utils.py`. Sem blueprints, sem ORM, sem camada de
  serviços — a lógica de cada rota vive na própria rota.
- **Estado**: todo o estado persistente está em dois lugares —
  o SQLite (`instance/`) e a pasta temporária de uploads (`fotos/`).
  A sessão é cookie assinado do Flask; o JWT do admin vive **na
  sessão**, não em header `Authorization`.
- **Execução**: `python app.py` → `app.run(host="127.0.0.1",
  port=5001, debug=<FLASK_DEBUG>)`. Não há servidor WSGI de
  produção configurado (gunicorn/waitress) — uso local.

---

## 3. Componentes principais

### 3.1 `app.py` — ponto de entrada e configuração

- `create_app() -> Flask`: cria o app, lê segredos do ambiente
  (`SECRET_KEY`, `JWT_SECRET_KEY` via `python-decouple`; sem valor
  definido, gera chave **efêmera** com `secrets.token_hex(32)` e
  avisa — as sessões são invalidadas a cada restart).
- Cookies de sessão: nome `facial_auth_session`, `HttpOnly`,
  `SameSite=Lax`, `Secure` conforme `SESSION_COOKIE_SECURE`,
  vida de 30 min (`PERMANENT_SESSION_LIFETIME`).
- Uploads: `UPLOAD_FOLDER = <raiz>/fotos`, `MAX_CONTENT_LENGTH =
  16 MB`.
- `CSRFProtect(app)` (Flask-WTF) em todas as rotas de formulário.
- `ProxyFix` **opcional** (import preguiçoso, só quando
  `TRUSTED_PROXIES > 0`): sem ele, atrás de um proxy reverso o
  `request.remote_addr` é o IP do proxy e o rate limiting vira
  global. Padrão `0` = comportamento atual.
- `init_db()` antes de `register_routes(app)` (ordem importa: em
  clone limpo o `instance/` ainda não existe).
- `@app.before_request _limpar_uploads_antigos()`: remove arquivos
  de `fotos/` com mais de 1 h, no máximo 1 vez a cada 10 min
  (throttle por `_ultima_limpeza`); falha de limpeza só loga.
- Handlers: **413** → flash "Arquivo muito grande" e redirect
  sempre para `url_for("acesso")` (nunca para o `Referer`,
  controlado pelo cliente); **404** → flash + redirect para
  `acesso`.

### 3.2 `routes.py` — rotas e regras de segurança

Constantes: `TOLERANCIA_RECONHECIMENTO = 0.6`,
`SESSAO_ADMIN_SEGUNDOS = 1800`, `MAX_TENTATIVAS_LOGIN = 5`,
`BLOQUEIO_LOGIN_SEGUNDOS = 300`.

- **`_salvar_upload_temporario(foto, pasta)`**: valida extensão,
  salva com nome UUID e valida o conteúdo com `validar_imagem()`
  **dentro** de um `try/except` que apaga o arquivo antes de
  relançar — a correção do achado F1: se a validação falhar, o
  chamador nunca conheceria o caminho para apagar no `finally`.
- **`_preparar_imagem(caminho)`**: redimensiona (via `utils`) e
  sobrescreve o temporário, para acelerar a detecção.
- **`_extrair_encoding(caminho)`**: `load_image_file` +
  `face_encodings`; levanta `ValueError` com 0 ou 2+ rostos.
- **`_remover_arquivo(caminho)`**: remove se existir; falha de
  remoção só loga. Chamado no `finally` de `/cadastro` e `/acesso`
  — o temporário é apagado **em todos os caminhos** (sucesso,
  erro de validação, erro interno).
- **`login_required`**: decorador das 4 rotas admin; exige
  `jwt_token` válido (HS256, `JWT_SECRET_KEY`, claim
  `user == "admin"`) na sessão; sem token, redirect para
  `admin_login` com `next=request.path` (relativo — correção F3).
- **`_redirecionamento_interno_seguro(proximo)`**: aceita só
  caminho relativo com barra inicial única; rejeita `//`,
  `\\`, `%2F`/`%5C` (correção F2 do bypass de open redirect).
- **`/admin_login` (POST)**: fail-closed — sem
  `ADMIN_PASSWORD_HASH` (ausente **ou vazio**, correção F4),
  recusa o login e registra o evento em `logs_acesso` (F11);
  bloqueio por IP após 5 falhas (5 min); comparação de usuário
  com `hmac.compare_digest` e `check_password_hash` **sempre**
  executado — com hash dummy (`_HASH_DUMMY`, gerado por
  inicialização) quando o usuário está errado, para o tempo de
  resposta não revelar se o usuário existe (F8); em caso de
  sucesso, `session.clear()` (rotação de sessão, F7) e JWT com
  `iat`/`exp` (UTC, 30 min).
- **`/acesso` (POST)**: compara o encoding enviado com **todos**
  os usuários do banco (`compare_faces`, tolerância 0,6) — busca
  linear O(n); no match, limpa token admin pré-existente (F7) e
  cria a sessão de usuário (`user_id`, `user_nome`).
- **`/dashboard`**: exige sessão de usuário comum (`user_id`),
  não o JWT de admin — checagem manual, não o decorador.
- **`/sair`**: limpa `user_id`, `user_nome`, `jwt_token` e
  `is_admin` (F7).
- **`/listar_usuarios`**: `SELECT id, nome, data_cadastro` —
  colunas explícitas; o encoding **nunca** sai do banco para o
  template.
- **`/remover_usuario/<id>` (POST)**: `DELETE ... WHERE id = ?`;
  distingue "removido" de "não encontrado" pelo `rowcount`.
- **`/visualizar_logs`**: paginação com validação (`pagina=abc`
  vira 1; `total_paginas` mínimo 1).

### 3.3 `models.py` — persistência (SQLite)

- `BASE_DIR`/`INSTANCE_DIR`/`DB_PATH`: o banco vive em
  `instance/banco_de_dados.db`; `_ensure_instance_dir()` cria o
  diretório, para o app rodar a partir de um clone limpo.
- `get_db_connection()`: `sqlite3.Row` (acesso por nome de
  coluna) + `PRAGMA foreign_keys = ON`.
- `init_db()`: idempotente (`CREATE TABLE IF NOT EXISTS`).
  - `usuarios (id, nome, encoding_rosto TEXT, data_cadastro)` —
    o encoding é JSON (`json.dumps`/`json.loads`), **nunca**
    `eval()`.
  - `logs_acesso (id, data_hora, usuario_id, nome_usuario,
    tipo_operacao, status, detalhes, ip_origem)` — com `CHECK`
    em `tipo_operacao` (`CADASTRO`, `ACESSO`, `REMOCAO`, `AUTH`)
    e `status` (`SUCESSO`, `FALHA`, `AVISO`), FK para
    `usuarios(id)`, e índice `idx_logs_data_hora`.

### 3.4 `utils.py` — logs, validação e imagem

- `registrar_log(tipo, status, detalhes, ...)`: insere em
  `logs_acesso`; **nunca levanta exceção** — uma falha de log não
  pode quebrar o fluxo principal. Usa `request.remote_addr` só
  quando há contexto de requisição.
- `arquivo_permitido(filename)`: whitelist de extensão
  (`png`, `jpg`, `jpeg`) — defesa em profundidade; o conteúdo é
  validado separadamente.
- `nome_arquivo_seguro(filename)`: `{uuid4().hex}.{ext}` — o
  nome original do usuário nunca é reutilizado (sem colisão, sem
  path traversal).
- `validar_imagem(caminho)`: `PIL.Image.open` + `verify()`;
  rejeita conteúdo não-imagem e imagens acima de
  `MAX_IMAGE_PIXELS = 50_000_000` (50 MP — bomba de
  descompressão; o tamanho vem do cabeçalho, sem decodificar).
  `Image.MAX_IMAGE_PIXELS` é ajustado no import.
- `resize_image(caminho, tamanho=(300, 300))`: converte para RGB
  e usa `thumbnail` (preserva a proporção — o resize anterior
  forçava 300×300 e distorcia o rosto).

### 3.5 `templates/` e `static/`

- `base.html` (layout) + `acesso.html`, `cadastro.html`,
  `admin_login.html`, `admin_usuarios.html`, `logs.html`,
  `dashboard.html`. Assets em `static/css/style.css` e
  `static/js/script.js`, referenciados com
  `url_for('static', filename='css/style.css')`.
- O dado biométrico nunca chega ao HTML: o template de usuários
  recebe só `(id, nome, data_cadastro)`. O formulário de remoção
  usa `POST` com confirmação única.
- `dashboard.html` mostra só o nome do usuário autenticado.

---

## 4. Fluxos de dados, segurança, escala e trade-offs

### 4.1 Fluxo de dados — cadastro (UC1)

```
POST /cadastro (nome + foto)
  → _salvar_upload_temporario: extensão OK → salva fotos/<uuid>.jpg
      → validar_imagem (conteúdo PIL + ≤ 50 MP); falha ⇒ apaga e ValueError
  → _preparar_imagem: resize p/ ≤ 300 px, RGB
  → _extrair_encoding: 1 rosto ⇒ [128 floats]; 0 ou 2+ ⇒ ValueError
  → INSERT usuarios (nome, json.dumps(encoding))
  → registrar_log(CADASTRO, SUCESSO)
  → finally: _remover_arquivo(caminho)   # o temporário nunca fica
```

### 4.2 Fluxo de dados — acesso (UC2)

```
POST /acesso (foto)
  → salvar + validar + resize (idem UC1)
  → face_encodings → 1 encoding
  → SELECT id, nome, encoding_rosto FROM usuarios   # busca linear
  → compare_faces([encoding_banco], encoding, 0.6) para cada usuário
  → match: limpa token admin, session[user_id/user_nome], log AUTH SUCESSO
       → redirect /dashboard
  → sem match: flash "Rosto não reconhecido", log AUTH FALHA
  → finally: _remover_arquivo(caminho)
```

### 4.3 Segurança — o que existe e onde

| Propriedade | Mecanismo | Arquivo |
|---|---|---|
| Senha admin sem default em claro | Hash via env, fail-closed (`if not hash_senha`) | `routes.py`, `.env.example` |
| Segredos sem fallback fixo | `SECRET_KEY`/`JWT_SECRET_KEY` do env; fallback efêmero | `app.py` |
| Sem `eval()` | Encoding como JSON | `routes.py`, `models.py` |
| Encoding nunca no browser | `SELECT` de colunas explícitas | `routes.py: listar_usuarios` |
| Upload validado | Extensão + conteúdo PIL + ≤ 50 MP + 16 MB | `routes.py`, `utils.py`, `app.py` |
| Sem path traversal / colisão | Nomes UUID | `utils.py` |
| Foto temporária nunca persiste | `finally` + remoção na validação (F1) + limpeza por idade | `routes.py`, `app.py` |
| Sem open redirect | `_redirecionamento_interno_seguro` | `routes.py` |
| Brute force no login | 5 tentativas → bloqueio 5 min por IP (segunda camada, em memória) + Flask-Limiter persistente em SQLite (5/min no login; 20/min em cadastro/acesso) | `routes.py`, `limiter_storage.py` |
| Segundo fator (MFA) | TOTP 6 dígitos, janela de 30 s, quando `ADMIN_TOTP_SECRET` está configurado (`/admin_mfa`); sem ele, login só com senha + aviso no log | `routes.py`, `docs/mfa-admin.md` |
| CSP / security headers | Flask-Talisman (`default-src 'self'`, `frame-ancestors 'none'`; `force_https` por env) | `app.py` |
| Health-check | `GET /health` → `{"status": "ok"}`, sem auth e fora do rate limiting | `routes.py` |
| Logs estruturados | Uma linha JSON por evento (acesso com método/caminho/status/duração) | `app.py` |
| Retenção de logs | 180 dias (`RETENCAO_LOGS_DIAS`); purge na limpeza periódica | `models.py`, `app.py` |
| Sem enumeração por timing | `compare_digest` + hash dummy sempre verificado | `routes.py` |
| Sessão | `HttpOnly`, `SameSite=Lax`, `Secure` opcional, rotação no login, 30 min | `app.py`, `routes.py` |
| CSRF | `CSRFProtect` em todos os forms | `app.py` |
| Debug off | `debug=config("FLASK_DEBUG", default=False)` | `app.py` |
| Proxy reverso | `ProxyFix` opcional e explícito | `app.py` |

**Limitações conhecidas (não corrigidas aqui, documentadas):**
JWT sem revogação (token roubado vale até expirar, 30 min);
MFA opcional (sem `ADMIN_TOTP_SECRET`, o login é só senha);
a senha padrão antiga do admin e os fallbacks fixos antigos
de `SECRET_KEY`/`JWT_SECRET_KEY` chegaram a ser commitados, mas o
histórico foi reescrito e o force-push executado em 2026-12-05 — os
valores antigos seguem comprometidos e **nunca devem ser
reutilizados** (ver `AUDIT-FIX-REPORT.md`, "Limpeza de histórico" e
"Publicação").

### 4.4 LGPD — biometria é dado sensível (art. 11)

O encoding facial é dado biométrico e, portanto, dado pessoal
**sensível** (LGPD, art. 11). Consequências diretas no desenho:

- **Minimização**: a foto enviada é temporária — apagada em todos
  os caminhos após a extração do encoding; só o encoding (não a
  foto) é persistido.
- **Não exposição**: o encoding nunca vai para o HTML, para os
  logs nem para o browser; só `id`/`nome`/`data_cadastro` chegam
  ao painel.
- **Exclusão**: remover o usuário apaga a linha — e com ela o
  encoding — imediatamente, sem prazo residual. (Os logs mantêm
  apenas nome e metadados do evento, por 180 dias.)
- **Base legal e consentimento**: a política de privacidade e os
  prazos de retenção/exclusão estão em `docs/privacidade-lgpd.md`;
  a base legal (em regra, consentimento, art. 11, I) e o canal para
  o titular exercer direitos são responsabilidade de quem opera o
  sistema — o sistema não coleta nem registra o consentimento.
- **Segredos**: senhas e chaves vivem só em variáveis de ambiente
  (`.env`, ignorado pelo `.gitignore`); o `.env.example` traz só
  placeholders vazios.

### 4.5 Escala e trade-offs

- **Busca linear por acesso**: cada `/acesso` carrega todos os
  encodings e compara um a um (O(n)). Funciona para dezenas/
  centenas de usuários; acima disso, o custo cresce com o banco
  e com o `dlib` em CPU. Evolução possível: índice aproximado
  (ex.: FAISS) ou busca por similaridade no banco — fora do
  escopo atual.
- **SQLite**: um escritor por vez; leituras concorrentes OK.
  Para multiusuário real, migrar para PostgreSQL.
- **Processo único local; 2 workers no Docker**: rodando com
  `python app.py`, não há workers nem fila — o upload e a detecção
  bloqueiam o processo durante o processamento da imagem. No Docker
  (gunicorn, 2 workers), o processamento continua síncrono por
  requisição. Para produção, separar o processamento (fila/worker)
  e servir com WSGI real.
- **Arquivos no disco local**: `fotos/` (temporários) e
  `instance/` são locais ao processo — não funcionam atrás de
  load balancer sem storage compartilhado.
- **Testes sem as dependências pesadas**: `dlib`/`face_recognition`
  são inviáveis em CI; os testes (`tests/`) usam stubs fiéis
  (Flask mínimo, JWT HS256 real, PBKDF2) e PIL/NumPy/SQLite
  reais. O fluxo completo no navegador ainda depende de
  verificação manual após `pip install -r requirements.txt`.

---

## 5. Mapa de arquivos

| Arquivo | Papel |
|---|---|
| `app.py` | Factory, config, segredos, cookies, CSRF, ProxyFix, Talisman (CSP), logs JSON, limpeza, handlers 413/404 |
| `routes.py` | Todas as rotas, auth admin, MFA TOTP, rate limiting, upload, matching, `/health` |
| `models.py` | SQLite: schema, conexões, `init_db`, retenção de logs (180 dias) |
| `utils.py` | Logs, validação de imagem, resize, nomes UUID |
| `limiter_storage.py` | Backend SQLite do Flask-Limiter (storage próprio, esquema `sqlite`) |
| `Dockerfile` | Imagem multi-stage (dlib, não-root `facial`, gunicorn 2 workers, HEALTHCHECK) |
| `templates/*.html` | Jinja: base, acesso, cadastro, admin_login, admin_mfa, admin_usuarios, logs, dashboard |
| `static/css/style.css`, `static/js/script.js` | Estilo e comportamento do front |
| `static/css/tokens.css` | Tokens de design (byte-idêntico ao do meu-portfolio) |
| `static/css/pico.min.css` | Pico.css v2.1.1 classless (admin, vendido localmente, sem CDN) |
| `requirements.txt` | Deps pinadas (Flask 3.1.3, face-recognition 1.3.0, dlib 19.24.2, …) |
| `.env.example` | Modelo das variáveis de ambiente (só placeholders) |
| `tests/` | Suite pytest: 78 de base (43 de fumaça + 35 de re-teste) + 24 do P1 (stubs, sem dlib) |
| `docs/architecture.md` | Este documento |
| `docs/threat-model.md` | Modelo de ameaça (STRIDE) |
| `docs/privacidade-lgpd.md` | Política de privacidade LGPD e retenção/exclusão |
| `docs/mfa-admin.md` | Configuração do MFA TOTP do admin |
| `CHANGELOG.md` | O que mudou, por versão |
| `CONTRIBUTING.md` | Como contribuir |
| `SECURITY.md` | Política de segurança e reporte de vulnerabilidades |
| `AUDIT-FIX-REPORT.md` | Auditoria e correções de 2026-12-05 (não commitado — fora do push) |
