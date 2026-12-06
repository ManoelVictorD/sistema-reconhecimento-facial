# Contribuindo — Sistema de Reconhecimento Facial

Obrigado por querer contribuir! Este projeto é mantido por uma pessoa
(Manoel Victor Duarte) e tem um foco específico: autenticação
biométrica local, com segurança e LGPD. Leia este guia antes de abrir
uma PR.

## Como contribuir

1. **Abra uma issue primeiro** para mudanças de comportamento, novas
   funcionalidades ou decisões de segurança — o mantenedor decide o
   rumo antes do código.
2. Faça um fork, crie uma branch a partir de `main` e abra a PR contra
   `main`, com descrição clara do que mudou e por quê.
3. **Nunca commite segredos**: `.env`, chaves, hashes reais de senha,
   fotos de pessoas reais ou bancos de dados (`instance/`, `fotos/`).
   O `.env.example` só aceita placeholders.
4. **Nada de dados biométricos reais em testes**: os testes usam
   imagens sintéticas (PIL) e encodings de stub. Nunca suba foto de
   rosto real nem encoding real.

## Ambiente de desenvolvimento

```bash
git clone https://github.com/ManoelVictorD/sistema-reconhecimento-facial.git
cd sistema-reconhecimento-facial
python -m venv .venv
# Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # preencha SECRET_KEY, JWT_SECRET_KEY e ADMIN_PASSWORD_HASH
python app.py          # http://127.0.0.1:5001
```

> O `dlib` exige CMake + compilador C++ e sua compilação é lenta.
> Os testes **não** precisam dele: usam stubs (ver `tests/conftest.py`)
> e só pedem `pytest`, `pillow` e `numpy`.

## Testes

```bash
python -m pytest tests/ -q
```

- Toda correção de bug ganha um teste que a reproduz antes de existir.
- Toda rota nova ganha teste (o harness usa stubs de Flask/dlib;
  leia `tests/conftest.py` antes de escrever o seu).
- Rode também `python -m bandit -r . -ll` — o CI falha com achados
  de severidade média ou acima.

## Padrões

- **Python**: código em português (nomes, mensagens, comentários),
  docstrings nas funções públicas, sem `eval`, sem segredo em código.
- **Commits**: mensagens em português, no imperativo
  (ex.: `"P1: adiciona MFA TOTP ao login admin"`).
- **Dependências**: versões fixas (`==`) no `requirements.txt`;
  bumps passam pelo Dependabot, nunca direto na `main` sem CI verde.
- **Segurança**: qualquer mudança de segurança (nova rota, novo
  segredo, novo fluxo de dados) atualiza `docs/threat-model.md` na
  mesma PR. Vulnerabilidade? Não abra issue pública — siga
  `SECURITY.md`.

## Documentação

- `docs/architecture.md` — como o sistema é hoje (não propostas).
- `docs/threat-model.md` — modelo de ameaça (STRIDE).
- `docs/privacidade-lgpd.md` — política LGPD e retenção/exclusão.
- `docs/mfa-admin.md` — configuração do MFA TOTP do admin.
- `CHANGELOG.md` — o que mudou, por versão.
