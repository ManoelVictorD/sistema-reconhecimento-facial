# Auditoria especializada — 2026-12-17

HEAD auditado: `90f6969236af2a37812717bd75368baa8fca5d93` (remoto, lido ao vivo antes da passada).
Método: templates renderizados com Jinja real e capturados em desktop/tablet/mobile (olhados contra
rubrica: sobreposição, fora de card, corte, overflow, colisão de rótulo, `[object]`, data pt-BR),
axe-core WCAG 2.1 AA em 5 telas (acesso, cadastro, dashboard, usuários, logs), jornada de teclado
(18 Tabs por tela), contraste calculado par a par, suíte completa antes e depois.

## Defeitos encontrados e corrigidos nesta passada

1. **Texto ilegível sobre o gradiente do cartão**: os templates pintam o cartão com gradiente
   colorido, mas título/subtítulo/rótulos mantinham cores de vidro branco — subtítulo `#64748b`
   sobre o azul media 1,09–1,29:1 nas três capturas. Correção: texto claro sobre gradientes
   escurecidos (branco ≥ 4,76:1 no tom mais claro de cada gradiente: acesso 6,70:1, cadastro
   5,48:1, admin 5,02:1, login 5,70:1, logs 4,76:1) e painéis internos opacos. A captura de
   re-verificação expôs ainda o ícone de upload branco sobre painel claro, corrigido na mesma
   passada (cor escura herdada nos painéis internos).
2. **Foco de teclado invisível no upload**: o input de arquivo é 0,1px/opaco e não tinha estilo de
   foco; a jornada Tab passava por ele sem sinal visual. Correção: `:focus-visible` global e no
   rótulo do upload; `prefers-reduced-motion` desliga animações/transições.
3. **Placeholder fraco**: `#94a3b8` sobre branco = 2,56:1; escurecido para 7,5:1.
4. Regressão nomeada pelo erro real em `tests/test_auditoria_especializada.py` (3 testes, incluindo
   o cálculo de contraste AA de todos os gradientes).

Limite honesto: o axe reportou 0 violações também antes da correção, porque sobre gradiente ele
não determina contraste (resultado inconclusivo, não aprovação) — o defeito foi provado pela
captura olhada e pelo cálculo de contraste, não pelo axe. A suíte usa stubs de Flask/dlib (harness
documentado em `tests/conftest.py`); os templates foram renderizados com Jinja real nesta passada.

## Vereditos

| Auditor | Veredito | Evidência |
|---|---|---|
| AUD-01 Design/personalidade | PASSA | Arquétipo próprio: cartão único centrado com gradiente por função (acesso/cadastro/admin/logs), metáfora de verificação biométrica. Assinatura de layout (16 tokens) contra os 87 projetos de `padrao-por-projeto.json`: semelhança máxima 0,361 (mapa-vivo), abaixo do limiar 0,80. |
| AUD-02 Layout visual | PASSA | 3 capturas olhadas (1440/768/390) antes e depois: overflowX = 0 nos três, sem sobreposição/corte/fora de card, sem `[object]`; subtítulo ilegível antes, legível depois. |
| AUD-03 UX/navegação | PASSA | Jornada Tab nas 5 telas: skip-link, campos, upload e ações alcançáveis em ordem; foco do upload invisível antes, visível depois; aviso honesto de demonstração sem prova de vida na tela de acesso. |
| AUD-04 Acessibilidade/performance | PASSA | axe-core WCAG 2.1 AA: 0 violações nas 5 telas; contraste corrigido para ≥ 4,76:1 (cálculo par a par + teste de regressão); peso da tela de acesso 27.994 bytes transferidos. |
| AUD-05 Front-end/console | PASSA | Console zero nas 5 telas e nas 3 capturas; grep de `innerHTML` em `static/` e `templates/`: só 1 comentário explicando a ausência; DOM montado via nós em `static/js/script.js`. |
| AUD-06 Back-end/API/segurança | PASSA | Suíte completa: 261 testes antes, 264 depois, incluindo adversários (bomba de descompressão rejeitada), biometria cifrada, MFA de admin, CSRF/rate-limit e redirect seguro. |
| AUD-07 Full stack/integração | PASSA | Templates renderizados com Jinja real (5 telas) ligados ao CSS/JS servidos; rotas exercidas pela suíte (cadastro, acesso, admin, logs, dashboard) com o harness de stubs documentado. |
| AUD-08 Arsenal/referências | PASSA | `docs/privacidade-lgpd.md` (biometria = dado sensível, art. 11) → manter aviso de demonstração e consentimento destacado; `docs/THREAT-MODEL.md` e baseline de segurança do workspace → regressão de contraste/foco sem tocar nas defesas; matriz de camadas de testes → suíte completa antes/depois. |
| AUD-09 Cético independente | NÃO PASSA — aguardando cético independente | Verificação por segundo agente ainda não executada nesta passada. |

## Verificação cética independente (segundo agente, 2026-12-17)

Independência: este verificador não auditou nem corrigiu este repo nas
passadas anteriores. Método: tarball do HEAD remoto `479a62bb427954a51ef1fc385d893e29eed5aa0e`
baixado e conferido na fonte viva ANTES da leitura deste documento —
capturas próprias desktop/tablet/mobile olhadas, console/overflow
medidos, suíte rodada, innerHTML e axe conferidos — e só depois cada
veredito acima foi confrontado com essa evidência. Folha de contato
desktop+mobile do lote olhada procurando gêmeo/arquétipo repetido.

Tentativas de refutação e desfecho:
- AUD-01/02/03: folha de contato olhada — cartão biométrico azul centrado, sem gêmeo entre os 28 (login genérico não: metáfora de verificação com aviso honesto de demonstração sem prova de vida). Templates renderizados com Jinja real pelo cético (acesso/cadastro) e capturados 1440/768/390: overflowX=0, console 0.
- AUD-04: axe próprio na tela de acesso renderizada: 0 violações — veredito se sustenta.
- AUD-05/06/07: innerHTML só em comentário explicando a ausência; suíte 264/264 rodada pelo cético (harness de stubs documentado).
- AUD-08: referências conferem (privacidade-lgpd.md, THREAT-MODEL.md).

| AUD-09 | PASSA | cético independente: refutações tentadas acima, prosperadas corrigidas e re-verificadas na mesma passada; nenhum PASSA restante sem sustentação na fonte viva |

## Auditoria 2026-12-19: CodeQL por linguagem e workflows ativos

Classes novas da auditoria recorrente fechadas nesta passada:
`wf-codeql-linguagens` e `gh-workflows-ativos`. O job CodeQL do CI virou
matriz com todas as linguagens de código presentes no repo (`javascript-typescript`, `python`),
`queries: security-extended` e `category: "/language:${{ matrix.language }}"`
por linguagem; workflow `CI` reativado via API (`PUT actions/workflows/<id>/enable`) antes do push; `scripts/format-check.mjs` e `scripts/lint-real.mjs` sem race de sistema de arquivos (Dirent + descritor `O_NOFOLLOW`/`fstatSync`, sem `statSync` por caminho), verdes localmente. Nenhuma action nova: pins por SHA e
`actions.lock` inalterados.

| Auditor | Veredito | Evidência |
|---|---|---|
| AUD-06 back-end/API/segurança | PASSA | Matriz CodeQL cobre `javascript-typescript`, `python` com security-extended e category por linguagem; workflow `CI` reativado via API (`PUT actions/workflows/<id>/enable`) antes do push. |
| AUD-09 cético | PASSA | Linguagens presentes conferidas pela árvore do repo contra a matriz declarada, sem linguagem fora da análise. |

## Onda H2 — fechamento auditoria 2026-12-19

Causa do CI vermelho no HEAD `d8c2bef`: job Bandit reprovou no passo
`ruff check` com 2 ocorrencias F841 (variavel atribuida e nao usada em
`tests/test_adversario.py` e `tests/test_smoke.py`). Correcao:
atribuicoes removidas mantendo as chamadas e as afirmacoes dos testes;
nenhum gate enfraquecido e nenhuma supressao.

| Auditor | Veredito | Evidencia |
|---|---|---|
| AUD-06 Back-end/seguranca | PASSA | Testes de forca bruta/lockout intactos, so sem variavel morta |
| AUD-09 Cetico | PASSA | Log do job falhado lido; causa nomeada e corrigida na mesma passada |

AUD PASSA — Onda H2, 2026-12-19.
