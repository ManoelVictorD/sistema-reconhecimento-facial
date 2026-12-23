# RUNBOOK de operacao: Sistema de Reconhecimento Facial (ESP-20)

Superficie operada: servico Flask auto-hospedado com SQLite, cadastro facial por upload e painel administrativo com MFA; nao e site publico. Procedimento derivado do
proprio repositorio (README, workflows, docs/SLO.md, docs/ROLLBACK.md,
SUPPORT.md e SECURITY.md) em 2026-12-23. Nada aqui inventa servico,
contato ou numero que o repositorio nao declare.

## Subida

instalar as dependencias travadas (`requirements.lock`), configurar o ambiente fora do repositorio e subir `app.py` atras do proxy do operador; imagem pelo `Dockerfile` da raiz quando o operador preferir container. Antes de publicar: CI verde no HEAD, design-lint e
orcamento de performance verdes, e conferencia visual da pagina ou
do painel quando a mudanca toca interface.

## Saude

CI roda pytest com stubs de dlib/face_recognition, lint, design-lint e visual-qa; em operacao, conferir login do admin, MFA e logs de acesso no painel apos cada subida. Objetivo e orcamento de erro em docs/SLO.md.

## Sintomas e primeiros sinais

Pagina fora do ar ou com conteudo estranho, workflow de uptime ou de
CI em falha, relato de usuario pela issue ou pelo canal de seguranca,
e alerta de dependencia (Dependabot, CodeQL ou secret scanning).

## Onde olhar: logs, métricas e health

Aba Actions do repositorio (CI, Pages, uptime, ZAP), logs do servico
quando auto-hospedado, e docs/SLO.md para o objetivo medido. O
canario de seguranca do repositorio nunca e acessado nem citado por
URL neste procedimento.

## Diagnóstico passo a passo

1. Confirmar o sintoma na superficie real, sem acessar link suspeito.
2. Identificar o ultimo commit e a ultima release boa.
3. Separar falha de publicacao, de dependencia e de conteudo.
4. Reproduzir localmente antes de corrigir, com teste que falha.

## Mitigação

operador unico (Manoel Victor Duarte), sem equipe de plantao: conter revogando sessoes e trocando credenciais do admin, preservar logs de acesso, avaliar biometria afetada e seguir docs/INCIDENT-RESPONSE.md e docs/RIPD.md.

## Rollback

ultima release boa: voltar codigo e imagem dela, restaurar o banco do backup do operador e conferir login, MFA e logs antes de reabrir (docs/ROLLBACK.md). Procedimento completo em docs/ROLLBACK.md.

## Alerta por taxa de queima do orçamento de erro

Com o orcamento de erro de docs/SLO.md: queima de 14,4x em janela de
1 h com confirmacao em 5 min pede mitigacao imediata; queima de 6x
em janela de 6 h com confirmacao em 30 min pede correcao no mesmo
dia. Abaixo disso, registrar e acompanhar no ciclo normal.

## Escalação

Mantenedor unico: Manoel Victor Duarte. issue pelos templates sem dado biometrico (SUPPORT.md); seguranca conforme SECURITY.md, nunca issue publica com detalhe exploravel.

## Pós-incidente

Registrar causa, impacto, correcao e teste de regressao no
CHANGELOG e, quando houver licao de processo, em
docs/INCIDENT-RESPONSE.md. Fechar so com CI verde no HEAD publicado
e a superficie conferida ao vivo.
