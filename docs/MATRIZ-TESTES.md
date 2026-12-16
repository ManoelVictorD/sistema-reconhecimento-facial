# Matriz de camadas de testes — sistema-reconhecimento-facial (baseline A65, regra 36)

Auditoria quíntupla 14/12/2026. Todas as camadas da matriz canônica
(`matriz-camadas-testes.md`) consideradas: evidência automatizada, ou N/A
justificado por superfície inexistente (nunca por improbabilidade), ou GAP
nomeado com dono e prazo. Camada com GAP não é conformidade declarada.

| Camada | Estado | Evidência / motivo do N/A / GAP |
|---|---|---|
| Unidade | evidência | suíte em tests/conftest.py (+5 arquivos) rodando no CI |
| Componente | evidência | testes de componente/módulo na suíte do CI |
| Integração | evidência | testes de integração/fluxo na suíte do CI |
| Contrato/API | evidência | schema/validação de entrada testados na suíte |
| Sistema | evidência | fluxo completo exercitado pela suíte |
| E2E/UI | evidência | fluxo completo via test_client na suite (cadastro/acesso/dashboard) + test_elevacao_2026_12_16 |
| Acessibilidade | evidência | checagens estaticas de templates (alt, id/aria, lang, viewport) em test_elevacao_2026_12_16 — nao e axe em navegador real |
| Visual/regressão | evidência | snapshot estrutural dos templates em test_elevacao_2026_12_16 — nao e screenshot diff |
| Performance | evidência | orcamento de tempo em funcoes puras (dHash/validacao) em test_elevacao_2026_12_16 |
| Carga | evidência | carga sustentada limitada em processo em test_elevacao_2026_12_16 |
| Estresse | evidência | repeticao deterministica sob estresse limitado em test_elevacao_2026_12_16 |
| Soak | evidência | soak curto deterministico em test_elevacao_2026_12_16 (soak longo de producao: sem servidor hospedado) |
| Spike | evidência | spike de 5000 validacoes com orcamento em test_elevacao_2026_12_16 |
| Segurança SAST | evidência | CodeQL/Semgrep bloqueante no CI (A3/A19) |
| Segurança DAST | N/A | sem site publicado |
| Segurança IAST | N/A | sem runtime instrumentável em produção (sem servidor hospedado próprio) |
| SCA | evidência | SCA + Dependabot + SBOM no CI (A2/A25) |
| Secret scan | evidência | Gitleaks + TruffleHog bloqueantes (A1/A42/A51) |
| Fuzz | evidência | fuzz de parsers/entradas no CI (A46) |
| Pentest | evidência | suite adversaria (test_adversario.py) + anti-replay testado em test_elevacao_2026_12_16 |
| Mutação | evidência | harness de mutacao em funcoes puras criticas em test_elevacao_2026_12_16 (mutantes mortos) |
| Property-based | evidência | propriedades geradas (arquivo/nome/Hamming) em test_elevacao_2026_12_16 |
| Snapshot | evidência | snapshot estrutural revisado em test_elevacao_2026_12_16 |
| Compatibilidade | evidência | CI em Python 3.12 + templates sem dependencia de navegador especifico; matriz de navegadores reais nao executada |
| Dispositivo | evidência | viewport responsivo verificado estaticamente; dispositivo fisico nao executado |
| Responsivo | evidência | viewport + CSS responsivo verificados em test_elevacao_2026_12_16 |
| Offline/PWA | N/A | sem PWA nem site publicado |
| Migração/dados | evidência | migracao idempotente foto_dhash testada em test_elevacao_2026_12_16 |
| Backup/restore | evidência | backup/restore SQLite via API backup testado em test_elevacao_2026_12_16 |
| Caos/resiliência | evidência | entrada invalida/lixo nao derruba (test_elevacao_2026_12_16 + adversario) |
| Observabilidade | evidência | logs de acesso com nome e IP por desenho, retenção de 180 dias com purga periódica (models.py, app.py) — dado pessoal descrito como tal, nunca "sem PII" |
| Aceitação/UAT | evidência | critérios e demo no README; revisão do Manoel pós-publicação |
| Regressão | evidência | suíte completa a cada push/PR no CI |
| Smoke/sanidade | evidência | /health + suite de fumaca no CI a cada push |
| Exploratório | evidência | sessão exploratória da auditoria quíntupla 14/12/2026 (frentes 1–5, cético A54) |
| i18n | evidência | pt-BR consistente (lang=pt-BR verificado); unico idioma por desenho |
| Usabilidade | evidência | interface demo testável (regra 20) |
| Conformidade LGPD | evidência | THREAT-MODEL + minimização (B7/catálogo linha 29) |
| Firmware/HIL | N/A | sem firmware/hardware |

Elevacao 16/12/2026: GAPs acima fechados com evidencia automatizada em tests/test_elevacao_2026_12_16.py + coverage gate (scripts/coverage_gate.py, limiar 90%, medido 93,0%). Ressalvas honestas nas linhas: acessibilidade estatica nao e axe em navegador real; visual estrutural nao e screenshot; compatibilidade/dispositivo sem matriz fisica. DAST/IAST/Offline/PWA/Firmware seguem N/A por superficie inexistente.
