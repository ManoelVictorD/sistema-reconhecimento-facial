# Resposta a incidentes — sistema-reconhecimento-facial

Data: 2026-12-07 · Baseline v2.3 (A26)

## Quem age

O sistema é operado por uma única pessoa (Manoel Victor Duarte),
que é também o administrador. Não há equipe de plantão: quem
detecta, contém e registra é o operador/administrador. Se ele não
estiver disponível, o sistema fica fora do ar — nunca continua
operando sem supervisão após um incidente. O sistema trata **dado
biométrico** (foto + encoding facial): todo incidente aqui é tratado
como potencialmente crítico até prova em contrário.

## Como detectar

- Logs de acesso (`logs_acesso`) — falhas de AUTH em volume,
  cadastros fora do padrão, logins admin fora de horário.
- Bloqueio por tentativas (`_tentativas_login`) disparando sem
  motivo aparente.
- CI vermelho, Dependabot, secret scanning ou CodeQL com alerta
  novo.
- Arquivo estranho em `fotos/` ou crescimento anormal do banco.

## Contenção (nesta ordem)

1. **Pare o app imediatamente** (pare o processo/container).
   Nenhum acesso biométrico acontece enquanto a causa é desconhecida.
2. **Preserve a evidência**: não apague `fotos/`, o banco
   (`instance/banco_de_dados.db`) nem os logs — copie-os para um
   diretório isolado antes de qualquer correção.
3. **Se houver suspeita de acesso indevido ao painel admin**:
   troque `SECRET_KEY` e `JWT_SECRET_KEY` (todos os tokens e
   sessões morrem), troque o `ADMIN_PASSWORD_HASH` e revogue o
   `ADMIN_TOTP_SECRET` (gere um novo e reconfigure o autenticador).
4. **Se houver suspeita de vazamento de fotos/encodings**:
   trate como incidente de dado pessoal sensível (LGPD — ver
   abaixo). Não compartilhe os arquivos com ninguém.
5. **Se houver arquivo malicioso em `fotos/`**: não o abra; mova-o
   para quarentena e confira se algum processo o executou.

## Classificação e prazo

| Severidade | Exemplo | Prazo para conter |
|---|---|---|
| Crítica | Acesso admin indevido; foto/encoding vazado; bypass do reconhecimento (falso positivo com foto) | Imediato (minutos) |
| Alta | Força bruta em andamento; upload malicioso aceito; JWT forjado | Até 4 h |
| Média | CI vermelho, alerta Dependabot, falha de login recorrente | Até 24 h |
| Baixa | Documentação desatualizada, aviso de depreciação | Próxima janela de manutenção |

## Comunicação

- **Dado biométrico é dado pessoal sensível (LGPD, art. 11)**:
  qualquer vazamento ou acesso indevido exige avaliação de
  comunicação à ANPD e aos titulares nos prazos legais — registre
  a avaliação na issue, mesmo que a conclusão seja "sem risco
  relevante".
- Não há usuários finais externos a avisar além dos titulares dos
  dados (os usuários cadastrados).

## Registro (obrigatório — nenhum incidente some sem registro)

Abra uma issue no repositório com:

- data/hora (America/Sao_Paulo), como foi detectado;
- o que aconteceu (rotas, IPs, horários, quantidades — sem colar
  fotos, encodings, senhas ou segredos);
- contenção aplicada e horário de cada passo;
- causa raiz (quando conhecida) e correção aplicada (commit);
- o que muda para não repetir (teste, alerta, controle novo).

## Pós-incidente

- Se o reconhecimento foi burlado (falso positivo), reavalie a
  tolerância (`TOLERANCIA_RECONHECIMENTO`) e o pipeline de
  cadastro antes de religar — não volte a operar com o mesmo
  limiar suspeito.
- Rode a suíte completa (`pytest tests/`) + o teste adversário
  antes de religar.
- Reavalie o `THREAT-MODEL.md` (e o `docs/privacidade-lgpd.md`)
  se o incidente revelar um vetor novo.
