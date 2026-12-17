# Design — sistema-reconhecimento-facial

Identidade própria (A92, auditoria quíntupla 17/12/2026): verificação
biométrica em índigo/violeta, com um gradiente por fluxo — login
violeta, cadastro verde, acesso azul, admin âmbar escuro, logs
grafite. Não usa a paleta da Armadaine nem tokens de outro projeto.

- Tokens: `static/css/tokens.css` (`--srf-*`: cor, gradientes por
  fluxo, tipografia de sistema sem fonte externa, espaçamento,
  raio, movimento, anel de foco). `static/css/style.css` consome os
  tokens; valor novo nasce no token, nunca solto no componente.
- Contraste: texto branco sobre os gradientes do cartão passa AA
  (travado em `tests/test_auditoria_especializada.py`) e o axe-core
  WCAG 2.1 AA roda no CI sobre as páginas renderizadas.
- Estados (A95): carregando com `aria-busy` + `role="status"` e
  botão travado contra envio duplo; vazio em logs/usuários sem
  registros; erro via flash `role="alert"` com caminho de
  recuperação. Todos exercitados no QA visual.
- QA visual (A94/A96): `scripts/visual-qa-check.mjs` captura
  desktop 1440, tablet 768 e mobile 390 de acesso, cadastro,
  admin-login e dashboard (templates reais, dados fictícios — LGPD),
  reprova overflow horizontal, violação axe grave e qualquer
  mensagem de console/pageerror. Regressão visual contra
  `tests/visual-baselines/` via `scripts/visual_diff.py` (diff de
  pixels, limite 1%); atualizar baseline só depois de olhar os
  screenshots novos.
