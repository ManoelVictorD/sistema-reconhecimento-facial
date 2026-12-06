# Política de Segurança

## Versões suportadas

| Versão | Suportada |
| ------ | --------- |
| `main` (atual) | ✅ |
| Tags/branches antigas | ❌ |

Correções de segurança são aplicadas na branch `main`. Não há
versões de manutenção: se você usa um clone antigo, atualize para o
`HEAD` mais recente antes de reportar.

## Reportando uma vulnerabilidade

**Não abra uma issue pública.** Vulnerabilidades de segurança devem
ser reportadas de forma privada, pelo GitHub Security Advisories:

1. Vá até a aba **Security** do repositório →
   **Report a vulnerability** (ou
   `https://github.com/ManoelVictorD/sistema-reconhecimento-facial/security/advisories/new`).
2. Descreva o problema com o máximo de detalhe: o que acontece,
   como reproduzir, qual o impacto e, se possível, em qual
   arquivo/linha.
3. Se a vulnerabilidade envolver dados biométricos ou credenciais,
   **não inclua dados reais** (fotos, encodings, hashes ou senhas)
   no reporte — descreva o mecanismo, não a vítima.

O que acontece depois:

- **Confirmação de recebimento em até 72 horas.**
- Avaliação do impacto e da severidade, correção em branch privada
  e, após a correção, divulgação coordenada (advisory público com
  os detalhes e a versão corrigida).
- Se você preferir, pode pedir crédito no advisory — ou permanecer
  anônimo.

Enquanto a correção não sai, **não divulgue a vulnerabilidade
publicamente** nem a explore contra instalações de terceiros.

## Resposta a incidentes

Quando um incidente de segurança é detectado (vazamento de segredo,
acesso indevido ao painel, exposição de dados biométricos, uso
indevido do sistema), o responsável segue estes passos, nesta ordem:

1. **Quem:** o responsável pela instalação (quem opera o sistema)
   conduz a resposta; se houver mais de um operador, um deles é o
   ponto único de contato.
2. **Conter:** revogue o acesso imediatamente — troque
   `ADMIN_PASSWORD_HASH` e `JWT_SECRET_KEY` (isso invalida todos os
   tokens e sessões), rode `FLASK_DEBUG=False` e, se o acesso veio
   de fora, tire o app do ar ou restrinja o acesso (firewall/proxy)
   até entender o alcance.
3. **Prazo:** conter em até 24 h; avaliar o alcance (quais usuários,
   logs e fotos foram tocados) em até 72 h.
4. **Comunicar:** se o incidente puder acarretar risco aos titulares
   (ex.: exposição de encodings/fotos), comunicar a ANPD e os
   titulares conforme a LGPD, art. 48 (ver
   `docs/privacidade-lgpd.md`, §6) — sem omitir o que foi exposto.
5. **Registrar:** anotar o incidente (data, o que aconteceu, o que
   foi contido, o que foi comunicado) e revisar o que falhou para
   não se repetir — ex.: segredo vazado vira rotação de segredo
   (abaixo) e revisão de quem tinha acesso ao `.env`.

## Escopo

Os itens abaixo são o núcleo de segurança deste projeto. Reportes
nessas áreas são prioritários; reportes fora delas também são
bem-vindos, mas podem levar mais tempo.

### Dados biométricos (LGPD, art. 11)

O encoding facial (128 floats) é dado biométrico — dado pessoal
**sensível** (LGPD, art. 11). O sistema foi desenhado para:

- persistir **só o encoding** (JSON no SQLite), nunca a foto enviada;
- apagar a foto temporária em **todos** os caminhos (sucesso, erro
  de validação, erro interno) — ver `routes.py:
  _salvar_upload_temporario` e o `finally` de `/cadastro` e
  `/acesso`;
- nunca expor o encoding no HTML, nos logs ou no browser (o painel
  admin recebe só `id`, `nome` e `data_cadastro`);
- apagar o encoding junto com o usuário (`DELETE` em
  `/remover_usuario`).

Vulnerabilidades nessa área — vazamento de foto ou de encoding,
persistência indevida, exposição no painel ou nos logs — são
tratadas com severidade máxima. Note que o sistema **não** coleta
nem registra consentimento e não implementa os direitos do titular
(acesso, eliminação, revogação): quem opera o sistema deve
providenciar a base legal e os processos correspondentes.

### Autenticação do admin

- A senha do admin é verificada por **hash** (`ADMIN_PASSWORD_HASH`,
  variável de ambiente); não existe senha padrão em código. Sem o
  hash (ausente ou vazio), o login fica **desabilitado**
  (fail-closed).
- Comparação de usuário em tempo constante (`hmac.compare_digest`)
  e verificação de hash sempre executada (com hash dummy quando o
  usuário está errado), para não revelar por timing se o usuário
  existe.
- Rate limiting em duas camadas: Flask-Limiter com backend
  persistente em SQLite (`instance/limiter.db`, sobrevive a
  reinícios e vale para todos os workers — 5 tentativas/min no
  login admin, 20/min em `/cadastro` e `/acesso`) + bloqueio
  progressivo em memória: 5 tentativas inválidas por IP → bloqueio
  de 5 minutos, dobrando a cada bloqueio seguinte (10, 20, 40 min)
  até o teto de 1 hora.
- Security headers via Flask-Talisman (CSP restritiva, HSTS quando
  `TALISMAN_FORCE_HTTPS=True`, `X-Content-Type-Options`,
  `Referrer-Policy`, `X-Frame-Options` via `frame-ancestors 'none'`).
- O login gera um JWT HS256 de 30 min, guardado na sessão Flask,
  com `jti` único por emissão. O logout **revoga** o token
  (blocklist por `jti` em `tokens_revogados`, purgada
  periodicamente) — um token roubado deixa de valer no logout,
  sem esperar os 30 min.

### JWT e sessão

- `SECRET_KEY` e `JWT_SECRET_KEY` vêm de variáveis de ambiente; sem
  elas, o app gera chaves **efêmeras** (sessões invalidadas a cada
  restart) e avisa no log.
- Cookies de sessão: `HttpOnly`, `SameSite=Lax`, `Secure` conforme
  `SESSION_COOKIE_SECURE`, vida de 30 min; a sessão é rotacionada
  (`session.clear()`) no login admin.
- O JWT carrega um `jti` único e o logout revoga o token (blocklist
  por `jti`, com purga periódica das entradas expiradas) — ver
  `models.revogar_token` / `token_revogado`.

### Uploads

- Whitelist de extensão (`png`, `jpg`, `jpeg`) **e** validação de
  conteúdo (`PIL.Image.verify()`); limite de 16 MB
  (`MAX_CONTENT_LENGTH`) e de 50 megapixels (bomba de
  descompressão).
- Nomes de arquivo UUID — o nome original do usuário nunca é
  reutilizado (sem colisão, sem path traversal).
- Fotos temporárias são apagadas após o processamento e as com mais
  de 1 h são limpas periodicamente.

### Segredos via ambiente

- Nenhum segredo (senha, chave, token) vive em código, template ou
  documentação: `SECRET_KEY`, `JWT_SECRET_KEY` e
  `ADMIN_PASSWORD_HASH` são lidos de variáveis de ambiente. O
  `.env.example` traz só placeholders vazios e o `.env` está no
  `.gitignore`.
- **Atenção:** a senha padrão antiga do admin e os fallbacks fixos
  antigos de `SECRET_KEY`/`JWT_SECRET_KEY` chegaram a ser commitados
  num repositório público antes da auditoria de 2026-12-05. O
  histórico foi **reescrito e o force-push executado** em 2026-12-05
  (`git filter-repo`, ver `AUDIT-FIX-REPORT.md` — "Limpeza de
  histórico" e "Publicação"): os valores foram purgados do histórico
  da branch `main` e substituídos por `***REMOVED***`. Mesmo assim,
  considere os valores antigos **vazados e nunca os reutilize** —
  clones feitos antes da reescrita ainda os têm, e os objetos antigos
  podem persistir no armazenamento do GitHub até a coleta de lixo.

### Rotação de segredos

- Rode os segredos **a cada 90 dias** e **imediatamente** quando
  houver suspeita de vazamento (ex.: `.env` exposto, operador
  desligado, incidente): gere novos `SECRET_KEY`,
  `JWT_SECRET_KEY` e `ADMIN_PASSWORD_HASH` (comandos no
  `README.md`), atualize o `.env` e reinicie o app.
- Trocar `SECRET_KEY` invalida todas as sessões Flask (logout de
  todo mundo); trocar `JWT_SECRET_KEY` invalida todos os JWTs
  (a blocklist antiga fica obsoleta e é purgada sozinha).
- `ADMIN_TOTP_SECRET`: ao rodar, o admin precisa cadastrar o novo
  segredo no aplicativo autenticador (ver `docs/mfa-admin.md`) —
  sem isso, o segundo fator fica inacessível.

## Boas práticas para quem opera o sistema

- Gere `SECRET_KEY`, `JWT_SECRET_KEY` e `ADMIN_PASSWORD_HASH` com os
  comandos do `README.md` e nunca os commite.
- Sirva por HTTPS (`SESSION_COOKIE_SECURE=True`) e, atrás de proxy
  reverso confiável, configure `TRUSTED_PROXIES` (sem ele, o rate
  limiting por IP vira global).
- Rode com `FLASK_DEBUG=False` e bind local (`127.0.0.1`) salvo
  atrás de proxy confiável. Em produção (Docker), o gunicorn roda
  com `--timeout 120` (o processamento facial pode demorar) e o
  upload é limitado a 16 MB.
