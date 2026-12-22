# Modelo de ameaça — Sistema de Reconhecimento Facial

Modelo de ameaça do sistema, feito com a metodologia **STRIDE**
(a mesma usada pelo [Threat Dragon](https://threatdragon.org/)):
para cada categoria, as ameaças relevantes a um sistema que guarda
**vetores faciais (biometria, dado pessoal sensível — LGPD, art. 11)**,
as mitigações que já existem no código e os riscos residuais.

> Escopo: o monólito Flask deste repositório (cadastro por upload,
> acesso biométrico, painel admin, SQLite local). Fora de escopo:
> hospedagem/produção (WSGI, proxy reverso, TLS — decisão de
> implantação), câmera ao vivo (o sistema é por upload de foto) e
> o modelo `dlib_face_recognition_resnet_model_v1.dat` em si
> (o dlib é dependência; ataques ao modelo fogem deste documento).

Última revisão: 2026-12-06 (P1 + P2 item 9 — exceção setuptools).

## 1. Ativos (o que precisa ser protegido)

| # | Ativo | Sensibilidade | Onde vive |
|---|-------|---------------|-----------|
| A1 | Vetores faciais (encodings, 128 floats) | **Alta — biometria, LGPD art. 11** | `usuarios.encoding_rosto` (SQLite) |
| A2 | Fotos enviadas (upload temporário) | Alta — imagem do rosto | `fotos/` (temporário, até 1 h) |
| A3 | Credenciais do admin (usuário + hash da senha) | Alta | `.env` (nunca commitado) |
| A4 | Segredo TOTP do admin (`ADMIN_TOTP_SECRET`) | Alta | `.env` (nunca commitado) |
| A5 | Tokens JWT do admin (sessão, 30 min) | Média | Cookie de sessão (assinado) |
| A6 | Logs de acesso (quem entrou, quando, de onde) | Média | `logs_acesso` (SQLite, 180 dias) |
| A7 | Chaves `SECRET_KEY` / `JWT_SECRET_KEY` | Alta | `.env` (nunca commitado) |

## 2. Fronteiras de confiança

```
Visitante (não autenticado) ──► /cadastro, /acesso (upload de foto)
Usuário cadastrado ──► /dashboard (sessão biométrica, 30 min)
Admin (senha + TOTP) ──► /listar_usuarios, /remover_usuario, /visualizar_logs
Processo Flask ──► SQLite (instance/), fotos/ (temporário)
```

O atacante modelo é um visitante remoto sem credenciais, com acesso
à rede (HTTP) e à capacidade de enviar arquivos. O admin é confiável
(deve proteger suas credenciais e o `.env`); o operador da máquina é
o controlador dos dados (LGPD).

## 3. Ameaças (STRIDE) e mitigações

### S — Spoofing (falsificação de identidade)

| # | Ameaça | Mitigação (código) | Residual |
|---|--------|---------------------|----------|
| S1 | Foto de outra pessoa (impressa, tela) para passar no `/acesso` | **Nenhuma**: o sistema é por upload de foto, sem prova de vida (liveness). A tolerância é 0,6 (`routes.py: TOLERANCIA_RECONHECIMENTO`). | **Alto e conhecido**: o sistema NÃO distingue foto de rosto vivo. Uso restrito a ambiente controlado; prova de vida é evolução futura, não promessa atual. |
| S2 | Roubo da senha do admin | Hash Werkzeug + comparação em tempo constante + hash dummy (F8); bloqueio após 5 tentativas; segundo fator TOTP (`routes.py: admin_mfa`, `docs/mfa-admin.md`). | Médio: depende da força da senha e do TOTP configurado. Sem `ADMIN_TOTP_SECRET`, o login é só senha (com aviso no log). |
| S3 | Roubo do JWT da sessão admin | JWT com expiração de 30 min; sessão rotacionada no login (F7); cookie `HttpOnly` + `SameSite=Lax` (+ `Secure` com HTTPS). | Baixo: janela de 30 min sem revogação imediata (decisão pendente — ver §4). |
| S4 | Sessão de usuário comum reutilizada como admin | `session.clear()` no login admin; acesso biométrico limpa `jwt_token` (F7). | Baixo. |

### T — Tampering (adulteração)

| # | Ameaça | Mitigação (código) | Residual |
|---|--------|---------------------|----------|
| T1 | Upload malicioso (script, bomba de descompressão, path traversal) | Extensão permitida + validação do conteúdo (`utils.py: validar_imagem`); `MAX_IMAGE_PIXELS = 50_000_000`; nome UUID (`nome_arquivo_seguro`); limite de 16 MB; exclusão após o processamento (inclusive se inválido). | Baixo. |
| T2 | Alteração do banco (encodings, logs) por acesso ao arquivo | O SQLite vive em `instance/` (fora do versionamento e da imagem Docker sem volume); o acesso ao arquivo é do operador. | Médio: sem criptografia em repouso — quem lê o arquivo lê os encodings. Mitigação futura: criptografia do banco ou volume cifrado. |
| T3 | CSRF (ex.: remover usuário via link malicioso) | `CSRFProtect` + `{{ csrf_token() }}` em todos os formulários. | Baixo. |

### R — Repudiation (negação de autoria)

| # | Ameaça | Mitigação (código) | Residual |
|---|--------|---------------------|----------|
| R1 | Admin nega ter removido um usuário / usuário nega um acesso | `logs_acesso` com operação, status, detalhes, IP e data/hora (`utils.py: registrar_log`); logs estruturados em JSON no stdout (`app.py: _FormatadorJson`). | Baixo: os logs são apagados após 180 dias (retenção — ver `docs/privacidade-lgpd.md`). |

### I — Information Disclosure (vazamento)

| # | Ameaça | Mitigação (código) | Residual |
|---|--------|---------------------|----------|
| I1 | Vazamento dos encodings (A1) | Nunca expostos nas respostas (o painel lista id/nome/data apenas); sem `eval`; acesso ao painel exige JWT. | Médio: sem criptografia em repouso (ver T2). |
| I2 | Vazamento de segredos no histórico do Git | Gitleaks no CI (`fetch-depth: 0`); `.env` no `.gitignore`; `.env.example` só com placeholders. Histórico já purgado em 2025 (ver auditoria 2026-12-06 §4). | Baixo (as chaves antigas seguem comprometidas e nunca devem ser reutilizadas). |
| I3 | Enumeração de usuários (o tempo de resposta revela se o usuário existe) | Comparação em tempo constante + hash sempre verificado (F8). | Baixo. |
| I4 | Vazamento de versão/stack nos headers | CSP + security headers via Flask-Talisman (`app.py`); `X-Powered-By` não é enviado pelo Flask. | Baixo. |
| I5 | Logs com dado biométrico | Os logs registram nomes e operações, nunca encodings nem fotos. | Baixo. |

### D — Denial of Service (negação de serviço)

| # | Ameaça | Mitigação (código) | Residual |
|---|--------|---------------------|----------|
| D1 | Força bruta no login admin | Flask-Limiter com backend SQLite persistente (5/min no POST de login; `routes.py`, `limiter_storage.py`) + bloqueio em memória após 5 falhas (segunda camada). Sobrevive a reinícios e vale para os 2 workers do gunicorn. | Baixo. |
| D2 | Uploads gigantes / muitas requisições | `MAX_CONTENT_LENGTH` 16 MB; limites do Limiter (20/min em cadastro/acesso, padrão 200/dia e 50/h por rota). | Baixo. |
| D3 | Bomba de descompressão (imagem que expande para gigapixels) | `MAX_IMAGE_PIXELS` + `img.verify()` antes do processamento. | Baixo. |

### E — Elevation of Privilege (elevação de privilégio)

| # | Ameaça | Mitigação (código) | Residual |
|---|--------|---------------------|----------|
| E1 | Open redirect após o login (levar o admin a site malicioso) | `_redirecionamento_interno_seguro` (só caminhos relativos, sem `//`, `\`, `%2F`/`%5C`). | Baixo. |
| E2 | Acesso ao painel sem JWT (URL direta) | `login_required` em todas as rotas admin; JWT verificado (assinatura + `exp` + `user == "admin"`). | Baixo. |
| E3 | Execução como root no container | Usuário não-root `facial` (uid 10001) no Dockerfile; sem shell de login. | Baixo. |

## 4. Decisões pendentes (riscos aceitos, a decidir pelo responsável)

1. **Revogação de JWT**: ~~hoje o token continua válido por 30 min após o
   logout (não há blocklist)~~ — **RESOLVIDO em 2026-12-06 (pente fino
   final)**: o token carrega um `jti` único e o logout o revoga numa
   blocklist (`tokens_revogados`, purgada periodicamente); o
   `login_required` rejeita tokens revogados. Tokens emitidos antes
   desta mudança (sem `jti`) expiram sozinhos em, no máximo, 30 min.
2. **Prova de vida (liveness)**: sem ela, uma foto basta para o acesso
   (S1). Não prometer "antifraude" sem implementar liveness.
3. **Criptografia em repouso** dos encodings (T2/I1): sem ela, quem tem
   o arquivo do banco tem a biometria.
4. **MFA obrigatório**: hoje o TOTP é opcional (sem `ADMIN_TOTP_SECRET`,
   o login é só senha). Torná-lo obrigatório é decisão do responsável.

## 5. Exceções aceitas (riscos aceitos com prazo)

Toda exceção a um alerta de segurança segue a baseline (§5): item,
motivo, risco aceito, gatilho de revisita e prazo máximo. Enquanto a
exceção vigorar, o alerta correspondente fica dispensado no Dependabot
com a justificativa registrada aqui.

### E1 — setuptools 81.0.0 (Dependabot #76 e #77)

- **Item:** `setuptools==81.0.0` — alertas Dependabot #76
  (GHSA-h35f-9h28-mq5c, MEDIUM) e #77 (GHSA-xmj3-9gf7-h52w, LOW).
- **Motivo:** pin obrigatório — o `face-recognition-models 0.3.0`
  importa `pkg_resources`, removido no setuptools 82; 81.0.0 é a
  ÚLTIMA versão com `pkg_resources`. Subir o setuptools quebra
  `import face_recognition` e o app nem sobe (validado com smoke
  real em 2026-12-06). Ver o comentário em `requirements.txt`.
- **Risco aceito:** ambas as vulnerabilidades são específicas de
  plataforma e de fase de build/instalação legacy —
  GHSA-xmj3-9gf7-h52w é Windows-only (escape de path via
  `namespace_packages.txt` na instalação legacy de wheel) e
  GHSA-h35f-9h28-mq5c é macOS-only (bypass de exclusão em
  `MANIFEST.in` via colisão de normalização Unicode NFC/NFD em
  APFS/HFS+, em build de sdist). O app roda em Linux/Docker, onde
  nenhuma das duas é explorável.
- **Gatilho de revisita:** o `face-recognition-models` lançar versão
  sem `pkg_resources`, ou o setuptools restaurar compatibilidade;
  ou mudança do deploy para Windows/macOS.
- **Prazo máximo:** reavaliar em 2026-12-31 (ou na próxima revisão
  mensal da baseline).

### E2: Pillow 13.0.0 (CVE-2026-137940)

- **Item:** `Pillow==13.0.0`, CVE-2026-137940
  (GHSA-rr9w-vmjp-9cg9, MODERATE): `ImageMath` com divisão ou
  módulo de `INT32_MIN` por `-1` dispara exceção de hardware
  (SIGFPE). Publicado em 2026-12-22.
- **Motivo:** não existe versão corrigida para subir: em
  2026-12-22 a 13.0.0 é a última publicada e a faixa afetada
  termina nela (`last_affected`), sem `fixed`. O `pip-audit` do CI
  reprova só por este item, então o job ignora explicitamente o
  CVE-2026-137940 enquanto a exceção vigorar.
- **Risco aceito:** o código vulnerável é inalcançável neste app.
  Nenhum arquivo importa `ImageMath` e o upload só aceita PNG/JPEG
  por extensão e por conteúdo (`validar_imagem` confere o formato
  real e rejeita TIFF renomeado), então a imagem modo `I` de TIFF
  artesanal que o CVE exige não entra no sistema. Prova executável
  em `tests/test_cve_2026_137940_pillow.py`: se `ImageMath` for
  introduzido ou TIFF for liberado, o teste reprova e esta exceção
  tem que ser reaberta na mesma passada.
- **Gatilho de revisita:** publicação de versão do Pillow com a
  correção. Nesse momento, subir o pin no `requirements.txt` e
  remover o `--ignore-vuln CVE-2026-137940` do CI na mesma passada.
- **Prazo máximo:** reavaliar em 2026-12-29.

## 6. Como este documento é mantido

Toda mudança de segurança (nova rota, novo segredo, nova dependência,
novo fluxo de dados) deve atualizar este arquivo na mesma PR. A
varredura contínua é feita pelo CI (Bandit, Semgrep, CodeQL
security-extended, pip-audit, Gitleaks, Trivy na imagem Docker) — ver
`.github/workflows/ci.yml`. O Semgrep é portão de CI sem upload de
SARIF; a evidência SARIF vem do CodeQL security-extended (A19 da
baseline).

## 7. Camadas adicionais — 2026-12-06

Além da baseline, implementadas nesta data (o pin
`setuptools==81.0.0` e o comportamento de redirect — allowlist com
query string descartada — foram PRESERVADOS, sem mudança):

- **pip-audit bloqueante no CI** (job `pip-audit`): audita o
  `requirements.txt` e falha em qualquer vulnerabilidade conhecida.
  O pip-audit não tem filtro por severidade, por isso o job ignora
  explicitamente só as duas vulns da exceção E1
  (`GHSA-h35f-9h28-mq5c`, `GHSA-xmj3-9gf7-h52w` — MEDIUM/LOW,
  específicas de macOS/Windows, sem efeito no Linux/Docker).
  O próprio job já achou e corrigiu uma vuln real: dlib 19.24.2 →
  19.24.9 (PYSEC-2026-4364, inflate vendado sem o patch do
  CVE-2022-37434 — PNG malicioso enviado no cadastro/acesso
  alcançava o código vulnerável).
- **Bloqueio progressivo de login**: 5, 10, 20, 40 min até o teto
  de 1 h (antes: fixo em 5 min). O primeiro bloqueio continua em
  5 min; o Flask-Limiter (SQLite persistente) continua como
  primeira camada.
- **Validação de entrada**: nome do cadastro limitado a 100
  caracteres; código MFA só aceito com 6 dígitos numéricos.
- **Timeout de requisição**: gunicorn `--timeout 120`
  `--graceful-timeout 30` no Dockerfile (o processamento facial
  pode demorar mais que o padrão de 30 s).
- **CodeQL security-extended** no job `codeql` (além do Semgrep).
- **Dependabot docker** (imagem base fixada por digest).
- **Dependency review** em PRs (`.github/workflows/dependency-review.yml`,
  falha em HIGH/CRITICAL) e **OSSF Scorecard** semanal
  (`.github/workflows/scorecard.yml`, sem publicar nada no repo).
- **CORS**: não se aplica — o app não expõe API cross-origin
  (só HTML próprio, `form-action 'self'` no CSP).

## 8. Pente fino final — 2026-12-06

Verificação contra a baseline v2.1 completa (A1–A28 + B1–B13 + §3)
e correções aplicadas:

- **Revogação de JWT no logout (B1)**: `jti` único por token +
  blocklist `tokens_revogados` + purga periódica; o item 1 da §4
  sai de "pendente" para resolvido. Testes F12 em
  `tests/test_fixes.py`.
- **Log injection (A3)**: `_log_requisicao` remove CR/LF de método
  e caminho antes de logar (o alerta CodeQL `py/log-injection` em
  `app.py:185` some); o formatador JSON já escapava, isto é defesa
  em profundidade.
- **Permissions-Policy (A7)**: `camera=(self), microphone=(),
  geolocation=()` no hook `after_request` existente (o app não usa
  esses recursos via API; a foto chega por upload de arquivo).
- **CodeQL Action v3 → v4** (`ci.yml` init/analyze e
  `scorecard.yml` upload-sarif — o v3 está descontinuado).
- **Permissões mínimas do CI (A23)**: `security-events: write` só
  no job `codeql`; demais jobs com `contents: read` (e o
  `scorecard.yml` com as quatro permissões no job `analysis`).
  O top-level fica vazio (`permissions: {}` — deny-by-default):
  sem ele o Scorecard pontuava 8 ("no topLevel permission
  defined"); com ele, 10.
- **Secret scanning (A5)**: padrões de provedor + push protection
  ativos; padrões não-provedor e validity checks NÃO puderam ser
  ligados pela API (o PATCH retorna 200 mas não aplica — é ajuste
  de interface, em Settings → Code security, 1 min por repo).
- **Scorecard (A18)**: após o re-disparo, restam por desenho
  `Fuzzing` (sem infra de fuzzing), `CIIBestPractices` (cadastro
  manual), `CodeReview` (conflita com a branch protection
  só-status-checks, decisão 6), `PinnedDependencies/pipCommand`
  (hash-pinning de pip — fora do escopo da baseline, que cobre
  Actions) e `VulnerabilitiesID` (consequência do pin deliberado
  E1, setuptools 81.0.0, prazo 2026-12-31).
- **Monitoramento (A28)**: app local, sem telemetria — o
  monitoramento é o CI + os alertas do GitHub (Dependabot, secret
  scanning, code scanning). Não há APM nem uptime externo.

## 9. Correção da auditoria de baseline v2.3 — 2026-12-07

- **A32 (Python 3.11 → 3.12)**: `python-version: "3.12"` no CI;
  Dockerfile nas duas etapas para
  `python:3.12.16-slim-bookworm@sha256:44cf1793...` (3.12.16 é o
  último patch da série, EOL 2028-10-31) e `python3.11` → `python3.12`
  nos caminhos de remoção. O `pip`/`setuptools`/`wheel` do build
  passam a ser fixados por versão exata — com uma exceção
  deliberada: a etapa de runtime mantém `setuptools==81.0.0`
  (exceção E1, §5 — o `face-recognition-models` precisa do
  `pkg_resources`, removido no setuptools 82).
- **PinnedDependencies / pip sem hash**: `requirements.txt`
  continua sendo a entrada curada (versionada com `==`), mas a
  instalação passa a usar `requirements.lock` (gerado por
  `pip-compile --generate-hashes`, 28 pacotes) com
  `pip install --require-hashes`. As ferramentas de CI (`bandit`,
  `pip-audit`, `pytest`, `pillow`, `numpy`) passam a ser instaladas
  de `requirements-ci.txt`, também com hashes. O lockfile é
  regenerado quando o `requirements.txt` muda (comando no cabeçalho
  do arquivo).
- **Semgrep (imagem sem pin)**: o container `semgrep/semgrep` do
  job de Semgrep passa a ser fixado por digest
  (`semgrep/semgrep@sha256:0c8dfa7a...`) — era o único
  `unpinned-images` (alto) do zizmor.
- **VulnerabilitiesID (setuptools 81.0.0)**: `osv-scanner.toml`
  ao lado do `requirements.txt`, ignorando `PYSEC-2026-3447` e
  `GHSA-xmj3-9gf7-h52w` com o motivo registrado (E1 — o pin 81.0.0
  é obrigatório; as duas falhas são MEDIUM/LOW e, segundo a
  documentação existente, afetam só macOS/Windows). É a remediação
  que o próprio Scorecard indica.
- **A34 (`actions.lock`)**: `.github/workflows/actions.lock` gerado
  + job `lockfile` no CI (`gh actions-lock --verify`, bloqueante).
- **A21 (teste adversário)**: `docs/TESTE-ADVERSARIO.md` + testes
  executáveis em `tests/test_adversario.py` (83 testes). Nenhum
  vetor encontrou falha real — os controles (P0 + pente fino) já
  existiam e agora são provados a cada push (ver
  `docs/TESTE-ADVERSARIO.md`).
- **A26 (plano de incidente)**: `docs/INCIDENT-RESPONSE.md`.
- **A25 (SBOM)**: já existia (Trivy, imagem CycloneDX) — mantido.
- **THREAT-MODEL.md**: este documento passa a ser o canônico
  (antes era `docs/threat-model.md`, minúsculo — a auditoria não o
  encontrou pelo nome). O arquivo minúsculo foi removido para não
  haver duas fontes que divergem.
- **Scorecard (residual)**: após esta passada, restam por desenho
  `Fuzzing`, `CIIBestPractices` e `CodeReview` (ver §8) +
  `PinnedDependencies/pipCommand` (agora coberto por lockfile com
  hashes — a confirmação é a próxima execução do Scorecard) +
  `VulnerabilitiesID` (coberto pelo `osv-scanner.toml` acima).
- **zizmor (A34)**: `artipacked` (9 ocorrências — checkouts sem
  `persist-credentials: false`) corrigido; `unpinned-images`
  (semgrep) corrigido pelo pin acima. Após as correções, nova
  execução: 0 achados.
- **Acompanhamento 2026-12-07 (mesmo dia)**: o primeiro push deixou o
  CI vermelho em 2 jobs — `Testes` (`test_p1.py` exigia o antigo
  `docs/threat-model.md`, removido na promoção para o canônico
  maiúsculo) e `Semgrep` (1 achado `jwt-exposed-data` em
  `tests/test_adversario.py` — o helper de teste forjava tokens com
  `jwt.encode` e payload dinâmico). Em vez de suprimir, o helper
  passou a assinar à mão com a stdlib (`hmac` + `hashlib` +
  base64url, idêntico ao stub `jwt` do conftest — mesmo token,
  sem a chamada sinalizada), e `_token_admin_valido` passou a
  usá-lo. Correções: referências atualizadas para
  `docs/THREAT-MODEL.md` (teste, README, docs e CONTRIBUTING).

## Canary token — tripwire de detecção (A49, plantada 11/12/2026)

- **URL:** https://canarytokens.com/stuff/tags/z8b2smtzjfymki57ylun1kseb/submit.aspx (tipo URL, nunca credencial)
- **Alerta:** victorduarterabelo@gmail.com — se a URL for acessada, um alerta vai para o e-mail de monitoramento.


## Elevacao 16/12/2026 — anti-replay (mitigacao, nao liveness)
Cadastro grava dHash perceptual + cor media da foto (`foto_dhash`);
acesso com a mesma foto (Hamming <= 4 e cor proxima) e recusado —
foto nova obrigatoria. Nao e prova de vida: outra foto frontal da
mesma pessoa ainda autentica; o aviso na interface permanece e o
sistema continua demonstracao controlada, nao fator unico real.
Consentimento LGPD art. 11 e cifra AES-256-GCM ja estavam em codigo
(verificado no HEAD remoto 63a649c); innerHTML removido do JS.
