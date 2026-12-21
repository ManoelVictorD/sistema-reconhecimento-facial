# Sistema de Reconhecimento Facial para Controle de Acesso

Sistema de autenticação biométrica em Python: cadastro facial por upload de
imagem, verificação por reconhecimento facial e painel administrativo com
logs de acesso.

> **Aviso — dados biométricos:** vetores faciais são dados pessoais
> sensíveis (LGPD, art. 11). Use este sistema apenas com base legal
> adequada e consentimento, em ambiente controlado, e nunca exponha o
> banco de dados ou o painel administrativo à internet sem HTTPS e
> controles de acesso.
>
> **Demonstração controlada (sem prova de vida):** o acesso é por foto
> enviada — quem tiver uma foto frontal da pessoa cadastrada pode ser
> reconhecido como ela. Não use como fator único de acesso em ambiente
> real; o cadastro é feito só por administrador autenticado, com
> consentimento específico registrado (base legal, versão do termo e
> instante), e o MFA do admin é obrigatório fora de desenvolvimento
> explicitamente sinalizado.

## Captura de tela

![Captura de tela da interface do projeto](tests/visual-baselines/acesso-desktop-1440.png)

## Funcionalidades

- Cadastro facial com validação de imagem (um único rosto, foto frontal)
- Verificação biométrica por upload de imagem
- Painel administrativo protegido por login (JWT + hash de senha) com
  segundo fator TOTP (código de 6 dígitos) — ver `docs/mfa-admin.md`
- Logs de acesso com paginação e retenção de 180 dias
- Remoção de usuários cadastrados (o encoding é excluído na hora)
- Proteção CSRF em todos os formulários
- CSP e security headers (Flask-Talisman)
- Rate limiting persistente em SQLite (sobrevive a reinícios; vale
  para múltiplos workers)
- Endpoint de health-check (`GET /health` → `{"status": "ok"}`)
- Logs estruturados em JSON
- Limpeza automática de uploads temporários

## Tecnologias

- **Backend:** Python, Flask, SQLite
- **Reconhecimento Facial:** face_recognition (Dlib)
- **Processamento de Imagem:** Pillow, NumPy
- **Autenticação:** PyJWT, Werkzeug (hash de senha), pyotp (MFA TOTP)
- **Segurança:** Flask-WTF (CSRF), Python-Decouple (configuração por ambiente),
  Flask-Talisman (CSP/security headers), Flask-Limiter + SQLite (rate limiting persistente)
- **Implantação:** Docker (multi-stage, usuário não-root), gunicorn
- **Frontend:** HTML, CSS, JavaScript

## Arquitetura

```
sistema-reconhecimento-facial/
├── app.py             # Ponto de entrada: cria o app Flask e registra as rotas
├── models.py          # Persistência SQLite (usuários e logs de acesso)
├── routes.py          # Rotas: cadastro, acesso, login admin, painel e logs
├── utils.py           # Logs, validação e processamento de imagem
├── limiter_storage.py # Backend SQLite do Flask-Limiter (storage próprio)
├── Dockerfile         # Imagem multi-stage (dlib, não-root, gunicorn)
├── requirements.txt   # Dependências com versões fixas
├── .env.example       # Modelo das variáveis de ambiente
├── docs/              # architecture, threat-model, privacidade-lgpd, mfa-admin
├── templates/         # Páginas HTML (Jinja2)
└── static/
    ├── css/style.css  # Entrada da cascata (importa as fatias abaixo)
    ├── css/style-estrutura.css    # Base, layout, formulários, botões, câmera
    ├── css/style-componentes.css  # Mensagens, tabelas, animações, responsivo
    ├── css/tokens.css # Tokens de design (byte-idêntico ao do meu-portfolio)
    ├── css/pico.min.css # Pico.css v2.1.1 (admin, vendido localmente)
    └── js/script.js   # Interações do frontend
```

Fluxo:

1. **Cadastro** (`/cadastro`): o usuário envia nome e foto; o sistema valida
   a imagem, extrai o vetor facial (128 dimensões) e o salva como JSON no
   SQLite. A foto é descartada após o processamento.
2. **Acesso** (`/acesso`): o visitante envia uma foto; o vetor é comparado
   com os cadastrados (tolerância 0,6) e, em caso de correspondência, uma
   sessão é criada e o painel do usuário é exibido.
3. **Administração** (`/admin_login`): login com usuário e senha (hash
   verificado com Werkzeug); com `ADMIN_TOTP_SECRET` configurado, pede
   o código de 6 dígitos do autenticador (`/admin_mfa`); emite um
   token JWT de 30 minutos para acessar `/listar_usuarios`,
   `/remover_usuario` e `/visualizar_logs`.

### Com Docker

```bash
docker build -t sistema-reconhecimento-facial .
docker run --rm -p 5001:5001 --env-file .env \
  -v facial-data:/app/instance \
  sistema-reconhecimento-facial
```

A imagem roda como usuário não-root (`facial`) com 2 workers gunicorn
e health-check no `/health`. O volume `facial-data` persiste o banco
(`instance/`) entre execuções — sem ele, os cadastros se perdem a cada
container novo.

## Como Executar

### Pré-requisitos

- Python 3.10+
- Git
- CMake e compilador C++ (exigidos pelo Dlib, no Windows e no Linux)

### Passo a passo

```bash
# 1. Clone o repositório
git clone https://github.com/ManoelVictorD/sistema-reconhecimento-facial.git
cd sistema-reconhecimento-facial

# 2. Crie e ative o ambiente virtual
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# 3. Instale as dependências
pip install -r requirements.txt

# 4. Configure as variáveis de ambiente
copy .env.example .env   # no Windows
# cp .env.example .env   # no Linux/macOS

# Edite o .env e defina SECRET_KEY, JWT_SECRET_KEY e ADMIN_PASSWORD_HASH.
# Gere o hash da senha do admin com:
python -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('sua-senha-forte'))"

# 5. Execute o sistema
python app.py
```

Acesse http://127.0.0.1:5001 — a página inicial é a verificação biométrica
(`/acesso`); o cadastro está em `/cadastro` e o painel em `/admin_login`.

## Variáveis de Ambiente

| Variável | Obrigatória | Descrição |
| --- | --- | --- |
| `SECRET_KEY` | Recomendada* | Chave da sessão Flask (gere com `secrets.token_hex(32)`) |
| `JWT_SECRET_KEY` | Recomendada* | Chave de assinatura dos tokens JWT do admin |
| `ADMIN_TOTP_SECRET` | Não | Segredo base32 do MFA TOTP do admin — **obrigatório**: sem ele o login admin é recusado, salvo `MODO_DESENVOLVIMENTO_SEM_MFA=true` em desenvolvimento sinalizado; ver `docs/mfa-admin.md` |
| `ADMIN_USERNAME` | Não (padrão: `admin`) | Usuário do login administrativo |
| `ADMIN_PASSWORD_HASH` | Sim | Hash Werkzeug da senha do admin — sem ele, o login admin fica desabilitado |
| `FLASK_DEBUG` | Não (padrão: `False`) | Ativa o modo debug — nunca em produção |
| `SESSION_COOKIE_SECURE` | Não (padrão: `False`) | Defina `True` quando servir por HTTPS |
| `TALISMAN_FORCE_HTTPS` | Não (padrão: `False`) | Força HTTPS nos headers do Talisman — `True` em produção |
| `LOG_LEVEL` | Não (padrão: `INFO`) | Nível dos logs JSON (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `RATELIMIT_STORAGE_URI` | Não (padrão: `sqlite://instance/limiter.db`) | Backend do rate limiting — `sqlite://<caminho>` (padrão) ou `redis://...` |
| `TRUSTED_PROXIES` | Não (padrão: `0`) | Nº de proxies reversos confiáveis na cadeia — só atrás de proxy confiável (ver Segurança) |

\* Sem `SECRET_KEY`/`JWT_SECRET_KEY` definidas, a aplicação gera chaves
efêmeras a cada inicialização: as sessões e os tokens JWT são invalidados
a cada restart. Defina ambas no `.env` para qualquer uso além de testes
locais. (Tornar as chaves obrigatórias — fail-closed quando
`FLASK_DEBUG=False` — é uma decisão pendente do responsável pelo projeto.)

## Segurança

- Segredos (`SECRET_KEY`, `JWT_SECRET_KEY`) e a senha do admin vivem apenas
  em variáveis de ambiente; nenhum segredo está no código.
- A senha do administrador é verificada por hash (Werkzeug) — nunca em texto claro.
- Login administrativo com bloqueio temporário após 5 tentativas inválidas
  por IP (segunda camada, em memória) **e** rate limiting persistente
  em SQLite via Flask-Limiter (5/min no login, 20/min em cadastro/acesso):
  o bloqueio sobrevive a reinícios e vale para os 2 workers do gunicorn.
  Atrás de um proxy reverso confiável, configure `TRUSTED_PROXIES` com
  o nº de proxies na cadeia para que o `request.remote_addr` seja o IP
  real do cliente (sem isso, o bloqueio passa a ser global).
- Segundo fator TOTP no login admin (código de 6 dígitos, 30 s) quando
  `ADMIN_TOTP_SECRET` está configurado — ver `docs/mfa-admin.md`.
- CSP e security headers via Flask-Talisman (`default-src 'self'`,
  `frame-ancestors 'none'`).
- Retenção: logs de acesso por 180 dias; encodings excluídos na hora
  na remoção do usuário; uploads temporários por no máximo 1 h — ver
  `docs/privacidade-lgpd.md`.
- Uploads aceitam apenas JPG/PNG, com validação do conteúdo da imagem,
  limite de 50 megapixels (proteção contra bomba de descompressão),
  nome de arquivo gerado (UUID) e exclusão após o processamento — inclusive
  quando a imagem é inválida (a foto nunca permanece em `fotos/`).
- Vetores faciais salvos como JSON (sem `eval`).
- **Canary token (A49):** tripwire de detecção — https://canarytokens.com/stuff/tags/z8b2smtzjfymki57ylun1kseb/submit.aspx — se alguém acessar essa URL, um alerta vai para o e-mail de monitoramento do mantenedor.

- CSRF ativo em todos os formulários; cookies de sessão com `HttpOnly` e
  `SameSite=Lax`.
- Redirecionamento após o login restrito a URLs internas (proteção contra
  open redirect).
- Logout revoga o JWT do admin (blocklist por `jti`, válida até a
  expiração de 30 min) — o token não continua valendo após o logout.
- `Permissions-Policy` restritivo: sem acesso a câmera, microfone ou
  geolocalização via API (a foto chega por upload de arquivo).

### Backup e recuperação

- **O que precisa de backup:** `instance/banco_de_dados.db` (usuários,
  encodings e logs de acesso). O `instance/limiter.db` é efêmero
  (rate limiting) e não precisa de backup; `fotos/` é transitória
  (uploads apagados após o processamento, no máximo 1 h) e também
  não precisa.
- **Como:** com o app parado, copie o arquivo do banco (ou use
  `sqlite3 banco_de_dados.db ".backup backup.db"`); guarde a cópia
  fora da máquina do app. O `.env` (segredos) é backupado à parte,
  pelo operador, nunca dentro do repositório.
- **RPO/RTO:** backup semanal (ou diário, se o cadastro for
  frequente); restauração = parar o app, recolocar o arquivo do
  banco e subir de novo (minutos). Teste a restauração a cada mês:
  um backup nunca testado não é um backup.
- **Perda total do banco:** os cadastros se perdem — não há como
  reconstruir um encoding sem a foto da pessoa. É por isso que o
  backup existe; o recadastro é o último recurso, não o plano.

## Documentação

- [Arquitetura](docs/architecture.md) — como o sistema é hoje.
- [Modelo de ameaça](docs/THREAT-MODEL.md) — STRIDE, com mitigações e
  riscos residuais.
- [Privacidade e LGPD](docs/privacidade-lgpd.md) — bases legais,
  direitos do titular e retenção/exclusão.
- [MFA do admin](docs/mfa-admin.md) — configuração do TOTP.
- [CHANGELOG](CHANGELOG.md) — o que mudou por versão.
- [CONTRIBUTING](CONTRIBUTING.md) — como contribuir.

## Próximos passos / Roadmap

- Liveness detection no cadastro/acesso (anti-foto de foto).
- Relatórios de acesso exportáveis pelo admin (com trilha de auditoria).
- Suporte a múltiplos administradores com papéis separados.

## Licença

MIT — veja [LICENSE](LICENSE).

<!-- Branch protection só-status-checks ativada em 2026-12-06 (decisão 6, camadas adicionais de segurança). -->


Matriz de camadas de testes (baseline A65): [docs/MATRIZ-TESTES.md](docs/MATRIZ-TESTES.md).

## Como usar

```bash
npm ci --ignore-scripts
python3 -m pip install -r requirements.txt  # quando houver
```

Testes: rode a suíte do repositório antes de qualquer mudança (comando no `package.json`/CI). Contribuição: veja `CONTRIBUTING.md`.
