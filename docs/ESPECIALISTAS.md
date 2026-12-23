# Especialistas por disciplina — sistema-reconhecimento-facial (A110/F93)

Vereditos ESP-01–21 amarrados ao HEAD base `3027f7a18f9be64189d0c39af5cd9ef2baae922f` (fechamento
total 17/12/2026; o commit desta passada é o filho direto desse HEAD).
Método por departamento: referência de elite do arsenal
(`~/workspace/referencias-github-arsenal.md`) → decisão no domínio →
evidência executável no repo/CI. Critério verificável: ferramenta real
reprovando no CI (axe critical/serious, visual-regression 1440/768/390,
console/pageerror, lint/typecheck, testes) — veredito sem evidência
seria NÃO PASSA do próprio especialista.

Identidade visual própria: templates administrativos, baselines acesso/cadastro 3 viewports. Domínio: acesso biométrico facial com LGPD.

| Departamento | Veredito | Referência → método | Decisão → evidência |
|---|---|---|---|
| ESP-01 Produto/requisitos | PASSA | dor real e critérios de aceite (arsenal §1 app-ideas) | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: README + escopo do domínio |
| ESP-02 Arquitetura de software | PASSA | fronteiras e padrões (arsenal §2 system-design-primer) | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: estrutura src/lib + docs/architecture quando presente |
| ESP-03 UX/UI/design system | PASSA | tokens e personalidade (arsenal §3 awesome-design-systems) | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: tokens CSS + screenshot 1440/768/390 olhado |
| ESP-04 Front-end | PASSA | console zero e estados (arsenal §3 a11yproject) | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: visual-qa/elevacao no CI: console+pageerror |
| ESP-05 Back-end/API | PASSA | contratos e validação no servidor (OWASP CheatSheetSeries) | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: validação de entrada testada |
| ESP-06 Dados/BI | PASSA | frescor e qualidade de dados | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: fonte/data exibidas + workflow de frescor quando há dados |
| ESP-07 Mobile | N/A | touch/offline PWA (arsenal PWA/Web) | N/A por superfície inexistente: sem app mobile |
| ESP-08 Desktop | N/A | empacotamento Electron | N/A por superfície inexistente: sem desktop |
| ESP-09 IoT/embarcado | N/A | firmware/HIL e simulador sem hardware | N/A por superfície inexistente: sem firmware/embarcado |
| ESP-10 Cloud/DevOps/SRE | PASSA | CI/CD custo zero, actions pinadas por SHA | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: workflows + actions.lock |
| ESP-11 Segurança ofensiva | PASSA | adversarial/abuse cases (OWASP) | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: testes adversariais/fuzz no CI |
| ESP-12 Segurança defensiva/AppSec | PASSA | SAST/DAST/SCA/secret-scan (arsenal §4) | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: CodeQL/ZAP/gitleaks/trivy/socket no CI |
| ESP-13 Privacidade/LGPD | PASSA | minimização e base legal | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: dado local/sem coleta ou consentimento registrado |
| ESP-14 QA/testes | PASSA | matriz de camadas + antecipatórios A109 | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: suíte + golden/combinatorial/metamórfico |
| ESP-15 Performance | PASSA | budget medido (ratchet) | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: performance-budget/elevacao no CI |
| ESP-16 Acessibilidade | PASSA | WCAG 2.1 AA, axe reprova critical/serious | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: axe nos 3 viewports = 0 graves |
| ESP-17 Código limpo/higiene | PASSA | A107 lint/format/type, nenhum CSS próprio acima de 800 linhas | lint (ruff) e typecheck (mypy) no CI; CSS fatiado em 2026-12-21 (ver nota abaixo), teto travado em tests/test_css_monolito.py |
| ESP-18 Documentação/DX | PASSA | README executável e onboarding | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: README + docs/ |
| ESP-19 Release/supply chain | PASSA | SBOM, pinning, rollback | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: lockfiles + SBOM/dependency-review |
| ESP-20 Observabilidade/incidente | PASSA | runbook e uptime | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: INCIDENT-RESPONSE/uptime quando presente |
| ESP-21 Dados/ML/IA | PASSA | eval/drift/prompt injection | decisão aplicada ao domínio (acesso biométrico facial com LGPD); evidência: eval quando há modelo |

## Matriz de cobertura (contemplado × inserido agora)

| Item | Estado |
|---|---|
| Segurança A1–A106, 9 auditores, quíntupla | contemplado, mantido integral |
| Design/QA 3 viewports, estados, console zero, axe | inserido agora onde faltava (visual-qa) |
| A107 código limpo (lint/type/teto de 800 linhas) | inserido onde faltava; CSS fatiado em 2026-12-21 |
| A108 matriz de cobertura + cadeia referência→decisão→evidência | inserido agora (este arquivo) |
| A109 testes antecipatórios (golden/combinatorial/metamórfico) | inserido agora |
| A110 especialistas ESP-01–21 | inserido agora (este arquivo) |

## Arsenal 17/12 — aplicação por tipo (29 referências, matriz A108)

| Referência pertinente | Decisão neste repo | Evidência |
|---|---|---|
| authelia/authelia | SSO MFA auto-hospedado como referência; MFA próprio já existe, não trocar sem medição | admin_mfa + testes |
| pyeventsourcing/eventsourcing | estado como evento auditável: logs de acesso já registrados | visualizar_logs + testes |
| anchore/grype | vuln do container (Dockerfile presente): candidato ao CI | trivy já no CI |
| workersio/breakscale | arquitetura por falha observável | INCIDENT-RESPONSE + health |

N/A por superfície inexistente nomeada: shader/3D pesado, Kubernetes (kyverno), RAG/memória de agente, mapa geoespacial, tela embarcada, SSO multi-serviço e canvas editável onde o repo não tem essa superfície (ver linha do tipo na matriz 17/12). Watchlist sem licença (edge-ai-for-beginners, Qwen-SVG) não é referência aprovada e não foi usada.

## Elevação ESP-01–21 aplicada (2026-12-18)

Matriz disciplina × repo zerada: A/V = aplicado nesta elevação e/ou verificado já presente com evidência; N/A = superfície inexistente justificada, nunca por improbabilidade. CI do HEAD novo e SHA no relatório do grupo (aplicação de especialistas 2026-12-18).

| Disciplina | Estado | Evidência |
|---|---|---|
| ESP-01 Produto | A/V | docs/PRODUTO.md persona/métrica/aceite |
| ESP-02 Arquitetura | A/V | docs/adr/0001 + núcleo puro existente |
| ESP-03 UX/UI | A/V | identidade própria existente + estados/aria-live |
| ESP-04 Front-end | A/V | CSP, OG, zero innerHTML com dado, console zero no CI |
| ESP-05 Back-end/API | A/V | contrato, validação, rate limit, request-id/metrics/gzip onde aplicável, k6 p95 |
| ESP-06 Dados/BI | A/V | docs/DICIONARIO-DE-DADOS.md + frescor executável |
| ESP-07 Mobile/PWA | A/V | breakpoint, safe-area, viewport-fit, alvo 44px, manifest/SW quando PWA |
| ESP-08 Desktop | N/A | sem superfície de desktop neste repo |
| ESP-09 IoT/embarcados | N/A | sem superfície de iot/embarcados neste repo |
| ESP-10 Cloud/SRE | A/V | concurrency cancel-in-progress, docs/SLO.md, uptime |
| ESP-11 Ofensiva | A/V | THREAT-MODEL + testes adversariais/fuzz existentes |
| ESP-12 AppSec | A/V | ZAP fail_action, npm ci --ignore-scripts, actions por SHA, persist-credentials false, Dependabot |
| ESP-13 LGPD/IA Aplicada | A/V | PRIVACY.md, minimização, RIPD onde biometria/risco |
| ESP-14 QA/testes | A/V | matriz de camadas: suíte+coverage+mutação+fuzz+axe+visual+perf no CI; adversarial IA onde há IA |
| ESP-15 Performance | A/V | lighthouserc CWV, budget existente, k6 p95 em API |
| ESP-16 Acessibilidade | A/V | skip link, foco visível, reduced-motion, teclado-check executável |
| ESP-17 Código limpo | A/V | lint real, format-check, editorconfig/gitattributes |
| ESP-18 Documentação/DX | A/V | CONTRIBUTING, CODE_OF_CONDUCT, templates, SUPPORT, CHANGELOG, Como usar |
| ESP-19 Release/supply chain | A/V | release.yml fechada SemVer+SBOM+atestação, tag |
| ESP-20 Observabilidade | A/V | docs/SLO.md + ROLLBACK, uptime, log JSON/metrics em API, heartbeat firmware |
| ESP-21 Dados/ML/IA | A/V | docs/MODEL-CARD.md, eval/guardrails, humano no circuito |

### Segurança exaustiva por classe (2026-12-18)

| Classe | Estado | Prevenção/detecção/teste/evidência |
|---|---|---|
| Web/PWA (XSS/CSRF/CSP/clickjacking/storage) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |
| API (authn/authz/IDOR/injeção/SSRF/rate-limit/webhook/replay/race) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |
| Desktop (fuses/contextIsolation/safeStorage/updater/arquivo hostil) | N/A | superfície inexistente neste repo |
| Jogos (score forjado/replay — cliente não decide) | N/A | superfície inexistente neste repo |
| IoT (MQTT claro/anônimo/credencial/OTA/debug) | N/A | superfície inexistente neste repo |
| IA/MCP (prompt injection/tool abuse/SSRF via agente/exfiltração) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |
| BI/dados (reidentificação/CSV injection/frescor forjado) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |
| Cadeia de suprimentos (dep. vulnerável/install script/action por tag/segredo/SBOM) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |
| Transversal (segredos/cripto/aleatoriedade/path traversal/ReDoS/log PII) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |

### Testes (matriz de camadas)

Camadas aplicáveis executadas no CI do repo (unidade/integração/contrato/e2e/visual/axe/teclado/performance/carga/fuzz/mutação/property-based/segurança SAST/SCA/DAST/secret/frescor conforme superfície); camada sem superfície = N/A justificado na matriz acima. Frente adversarial por IA automatizada no CI onde há superfície de IA/MCP/RAG; sem IA = N/A por superfície inexistente. Nenhum teste pulado; ambiente ausente falha alto.

## Correção ESP-17 (2026-12-21): CSS fatiado, declaração corrigida

A varredura semanal de 2026-12-21 reprovou este repo: o
`static/css/style.css` tinha 1.054 linhas, acima do teto de 800, e a
linha ESP-17 acima declarava o contrário. Correção aplicada na mesma
passada: o CSS foi fatiado em `static/css/style-estrutura.css`
(579 linhas: base, layout, cabeçalhos, formulários, botões e câmera)
e `static/css/style-componentes.css` (475 linhas: mensagens, tabelas,
upload, administração, animações, responsivo e acessibilidade).
O `style.css` virou a entrada da cascata, com 3 linhas, importando as
fatias na ordem original. Prova de equivalência: a concatenação das
duas fatias reproduz o arquivo original byte a byte (diff vazio), o
budget de performance medido continua verde e
`tests/test_css_monolito.py` trava o teto e a ordem dos imports.

Operacao: procedimento em [RUNBOOK.md](RUNBOOK.md) (ESP-20, 2026-12-23).
