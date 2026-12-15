# MFA do admin (TOTP) — guia de configuração

O login administrativo tem **segundo fator TOTP** (código de 6
dígitos, janela de 30 s, RFC 6238 — o mesmo do Google Authenticator,
Microsoft Authenticator, Authy e similares). Implementado em
`routes.py` (`admin_mfa`, `_codigo_mfa_valido`) com `pyotp`.

## 1. Ativar (feito pelo responsável, uma vez)

```bash
# 1. Gere o segredo (base32) — rode LOCALMENTE, nunca num chat/servidor:
python -c "import pyotp; print(pyotp.random_base32())"

# 2. Coloque o valor gerado no .env (nunca commite o .env):
ADMIN_TOTP_SECRET=<segredo-base32-gerado>

# 3. Cadastre no aplicativo autenticador. URI de provisionamento
# (troque <segredo-base32-gerado> pelo valor gerado no passo 1):
python -c "import pyotp; print(pyotp.TOTP('<segredo-base32-gerado>').provisioning_uri('admin', issuer_name='Reconhecimento Facial'))"
# otpauth://totp/admin?secret=<segredo-base32-gerado>&issuer=Reconhecimento%20Facial
```

Com o segredo no `.env`, o login passa a ter duas etapas: senha
correta → tela de código (6 dígitos) → painel. Sem o segredo, o
login admin é **recusado** (fail-closed, auditoria quíntupla
15/12/2026): painel que lista/remove biometria não abre só com senha.
A única exceção é desenvolvimento explicitamente sinalizado com
`MODO_DESENVOLVIMENTO_SEM_MFA=true` no ambiente — nunca em produção.

## 2. Como funciona

- O JWT do admin só passa a valer **depois** do código: entre a senha
  e o código, ele fica guardado na sessão como `mfa_token` (o
  `login_required` só aceita `jwt_token`), e a sessão é rotacionada
  (`session.clear()`) nas duas etapas.
- O código é verificado com tolerância de 1 janela (30 s para cada
  lado — `valid_window=1`), para absorver relógio dessincronizado.
- Cada tentativa de código passa pelo rate limiting (5/min no POST).
- O destino após o login (`?next=...`) é preservado através do MFA e
  continua protegido contra open redirect.

## 3. Perdeu o acesso ao autenticador?

O MFA é recuperável **somente por quem tem acesso ao servidor**:

1. Remova (ou comente) `ADMIN_TOTP_SECRET` do `.env` e reinicie o app
   — o login volta a ser só senha (com aviso no log).
2. Gere um **novo segredo**, cadastre no aplicativo e coloque no `.env`.
3. Reinicie novamente. O segredo antigo fica inválido.

> Nunca compartilhe o segredo por chat, e-mail ou print: quem tem o
> segredo gera códigos válidos. Se o segredo vazar, troque-o pelo
> procedimento acima.

## 4. Relógio

O TOTP depende do relógio: se o servidor e o celular divergirem mais
de ~1 minuto, os códigos falham. Mantenha o relógio do servidor
sincronizado (NTP) — em container Docker, o relógio é o do host.
