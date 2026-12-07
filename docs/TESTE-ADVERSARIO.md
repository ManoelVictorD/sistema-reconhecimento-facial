# Teste adversário — sistema-reconhecimento-facial

Data: 2026-12-07 · Baseline v2.3 (A21) · Executor: teste automatizado
`tests/test_adversario.py` (83 testes, `pytest`, sobre o harness de
stubs em `tests/conftest.py`) + verificação manual dos controles que
não cabem em teste.

O adversário aqui é quem usa as rotas HTTP como um atacante usaria:
nomes de arquivo hostis, imagens falsas ou bombas de descompressão,
força bruta no login, códigos MFA fora do formato, tokens JWT
falsificados/expirados/revogados e destinos de redirect externos.
Cada vetor tem que resultar em **rejeição com mensagem amigável** —
nunca em arquivo fora da pasta, acesso sem credencial ou 500.

## Vetores executados (todos passam)

| # | Vetor | Resultado |
|---|---|---|
| 1 | Open redirect via `next` no login (`https://evil.com`, `//evil.com`, `///evil.com`, `/\evil.com`, `/%2Fevil.com`, `javascript:`, `data:`, `vbscript:`, `HTTP://EVIL.COM`, `https:evil.com`) | Seguro: `_destino_redirect_seguro` devolve o padrão `/listar_usuarios`; o destino sempre vem da allowlist de rotas, nunca do texto do usuário. |
| 2 | `next` interno válido (`/dashboard`, `/listar_usuarios?next=/x`, `/admin_login?next=https://evil.com`) | Seguro: respeitado quando interno (a query é descartada — o `next` aninhado não vaza). |
| 3 | Upload com traversal no nome (`../../../etc/passwd.jpg`, `..\..\windows\system32.jpg`, `/etc/passwd.jpg`) | Seguro: o nome original nunca é reutilizado — o arquivo salvo tem nome UUID dentro de `fotos/`; nada é criado fora da pasta. |
| 4 | Upload com byte NUL no nome (`foto.jpg\x00.png`, `foto.png\x00.jpg`) | Seguro: o NUL morre com o nome original (o arquivo salvo é o UUID); o cadastro é aceito normalmente. |
| 5 | Upload com extensão não permitida (`.exe`, `.jpg.exe`, `.pdf`, `.svg`, sem extensão, `.png.exe`, `foto.jpg ` com espaço, `foto.png `) | Seguro: rejeitado com "Formato não permitido" — a extensão é checada no nome E o conteúdo é validado depois. |
| 6 | Texto com extensão `.png` (extensão falsificada) | Seguro: `validar_imagem` rejeita — só o conteúdo prova o tipo. |
| 7 | Bomba de descompressão (PNG com IHDR de 100000×100000 e de 8000×8000 = 64 MP) | Seguro: o Pillow levanta `DecompressionBombError` no `Image.open` (limite do app: 50 MP — o caso 64 MP passa do limite do app mas ficaria ABAIXO do padrão do Pillow, então é o limite do app que rejeita); nenhum pixel é decodificado. |
| 8 | Upload sem arquivo / nome vazio | Seguro: rejeitado com "Nenhuma foto selecionada". |
| 9 | Cadastro sem rosto / com múltiplos rostos | Seguro: rejeitado ("Nenhum rosto detectado" / "Múltiplos rostos"). |
| 10 | Nome com injeção SQL (`'; DROP TABLE usuarios; --`) | Seguro: inserido literalmente (query parametrizada); a tabela continua intacta e o próximo cadastro funciona. |
| 11 | Nome com `<script>alert(1)</script>` | Seguro: armazenado literal; a saída é escapada pelo Jinja (autoescape). |
| 12 | Nome com menos de 3 ou mais de 100 caracteres | Seguro: rejeitado ("Nome inválido"). |
| 13 | Acesso biométrico com rosto desconhecido | Seguro: "Rosto não reconhecido", sem sessão criada. |
| 14 | Acesso biométrico após login admin | Seguro: o token admin NÃO sobrevive (F7) — o usuário comum não herda o painel. |
| 15 | Força bruta: 5 senhas erradas + a 6ª com a senha CERTA | Seguro: bloqueado por 5 minutos ("Muitas tentativas"); o bloqueio é progressivo (5, 10, 20, 40 min, teto 1 h). |
| 16 | Login correto após falhas | Seguro: limpa o registro de tentativas do IP. |
| 17 | Usuário errado + senha certa | Seguro: mesma mensagem genérica ("Credenciais inválidas") — não vaza se o usuário existe; o hash é sempre verificado (dummy quando o usuário está errado, F8). |
| 18 | Login sem `ADMIN_PASSWORD_HASH` configurado | Seguro: "Login administrativo não configurado" — hash vazio nunca chega ao `check_password_hash` (F4). |
| 19 | MFA: código errado, 5 dígitos, 7 dígitos, letras, vazio, com espaços, com espaço no meio | Seguro: todos rejeitados; o token só vale após o código certo. |
| 20 | MFA: código correto / da janela anterior (30 s) | Seguro: aceito (tolerância de 1 janela); o token passa a valer. |
| 21 | MFA: código de 2 janelas atrás (61 s) | Seguro: rejeitado. |
| 22 | MFA sem login prévio | Seguro: redireciona para `/admin_login`. |
| 23 | JWT com assinatura errada / `alg: none` / expirado / sem perfil admin | Seguro: todos rejeitados; a sessão é limpa e o acesso vai para o login. |
| 24 | JWT revogado no logout, reutilizado dentro da validade | Seguro: a blocklist por `jti` recusa o token mesmo dentro dos 30 min. |
| 25 | JWT válido | Seguro: entra no painel (o controle positivo — o teste prova que o portão abre para quem deve). |
| 26 | `/health` sem autenticação | Seguro: responde 200 com `{"status": "ok"}`, sem expor versão ou detalhe interno. |

## Achados

Nenhum vetor encontrou falha real: os controles já existiam (P0 de
2026-12-06 + pente fino) e o teste adversário os **prova** — antes
desta passada eles eram documentados, agora são executados a cada
push no CI.

## Como rodar

```bash
python -m pytest tests/test_adversario.py -q   # 83 testes
python -m pytest tests/ -q                     # suíte completa
```

## Limitações (o que NÃO foi testado)

- **Rate limiting real**: o stub do Flask-Limiter no harness é
  no-op — a imposição de `5 per minute` no login e `20 per minute`
  no cadastro/acesso só existe com o Flask-Limiter real. O bloqueio
  por tentativas (`_tentativas_login`, testado no vetor 15) é a
  camada que o teste cobre.
- **Escape Jinja nos templates**: o stub não renderiza Jinja de
  verdade — o autoescape é o controle declarado, não exercitado.
- **dlib/face_recognition real**: os stubs controlam `face_count` e
  `encoding`; o comportamento do modelo real (falso positivo com
  foto, gêmeos, iluminação) é fora do escopo do teste adversário.
- **CSRF real**: o stub do Flask-WTF é no-op; o CSRF é exercitado
  só em produção.
