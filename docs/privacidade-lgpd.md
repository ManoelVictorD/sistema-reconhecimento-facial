# Política de privacidade e proteção de dados — Sistema de Reconhecimento Facial

Política de tratamento de dados pessoais deste sistema, conforme a
**LGPD (Lei nº 13.709/2018)**. Última revisão: 2026-12-06 (P1).

> Este documento descreve o que o sistema **faz hoje**. Não é uma
> promessa de conformidade para outros usos: quem opera o sistema
> (controlador) é responsável por garantir base legal, consentimento e
> segurança no seu contexto de uso.

## 1. Quais dados são tratados

| Dado | Classificação (LGPD) | Origem | Onde fica |
|------|----------------------|--------|-----------|
| Vetor facial (encoding, 128 floats, JSON) | **Dado pessoal sensível — biometria** (art. 5º, II; art. 11) | Foto enviada no cadastro | `usuarios.encoding_rosto` (SQLite) |
| Nome completo | Dado pessoal (art. 5º, I) | Formulário de cadastro | `usuarios.nome` (SQLite) |
| Foto enviada (upload) | Dado pessoal sensível — imagem do rosto | Upload no cadastro/acesso | `fotos/` — **temporária**, excluída após o processamento (no máximo 1 h, pela limpeza periódica) |
| Logs de acesso (operação, status, data/hora, IP, nome) | Dado pessoal | Uso do sistema | `logs_acesso` (SQLite) |
| Credenciais do admin | Dado de autenticação | `.env` do operador | Nunca no banco nem no código |

**O que o sistema NÃO guarda:** a foto original após o processamento
(é excluída no `finally` do cadastro/acesso, inclusive quando inválida);
o encoding nunca aparece nas telas nem nas respostas (o painel lista
apenas id, nome e data de cadastro).

## 2. Base legal (art. 11 — dados sensíveis)

Biometria é dado pessoal **sensível** e, pelo art. 11, só pode ser
tratada com uma das bases do inciso I ou II. Para este sistema, a base
aplicável é, em regra, o **consentimento do titular** (art. 11, I) —
colhido **antes** do cadastro, de forma específica, destacada e
revogável a qualquer momento. Sem consentimento (ou outra base do
art. 11 aplicável ao caso concreto), **não cadastre ninguém**.

Desde a auditoria quíntupla de 15/12/2026, o cadastro é feito apenas
por administrador autenticado e o sistema **registra o consentimento**:
base legal, versão do termo (`termo-biometria-v1-2026-12-15`) e instante
do aceite ficam gravados no cadastro; sem o aceite destacado no
formulário, o cadastro é recusado antes de salvar a foto.

## 3. Princípios (art. 6º) — como o sistema os atende

- **Finalidade e adequação**: o encoding só serve para autenticar o
  titular no controle de acesso; não é usado para outro fim nem
  compartilhado com terceiros.
- **Necessidade (minimização)**: só são guardados nome + encoding; a
  foto é descartada após a extração do vetor.
- **Livre acesso e qualidade**: o titular pode pedir confirmação,
  acesso e correção (ver §5).
- **Segurança e prevenção**: hash de senha, JWT de 30 min, MFA TOTP do
  admin, CSRF, CSP/security headers, rate limiting persistente,
  validação de upload — ver `docs/THREAT-MODEL.md`.
- **Não discriminação**: a tolerância de reconhecimento é a mesma para
  todos (0,6); falsos negativos/positivos são tratados com nova tentativa
  ou recadastro, nunca com bloqueio punitivo automático.
- **Responsabilização**: logs de acesso (180 dias) e este documento.

## 4. Retenção e exclusão (arts. 15, 16 e 18, VI)

| Dado | Prazo | Como é executado |
|------|-------|------------------|
| Encoding + nome (usuário ativo) | Enquanto o cadastro estiver ativo | — |
| Encoding + nome (remoção) | **Exclusão imediata, sem prazo residual** | `remover_usuario` apaga a linha do banco na hora (o encoding some junto); o log da remoção registra só o ID, nunca o vetor |
| Logs de acesso | **180 dias** (`models.py: RETENCAO_LOGS_DIAS`) | `purgar_logs_antigos()` remove os mais antigos na limpeza periódica (no máximo 1 vez a cada 10 min) |
| Foto enviada (upload) | **No máximo 1 hora** | Excluída após o processamento; a limpeza periódica remove resíduos com mais de 1 h |
| Contadores do rate limiting | Duração da janela (minutos) | Expiram sozinhos no `instance/limiter.db` |

**Fim do tratamento**: quando o titular revoga o consentimento ou
pede a eliminação, o cadastro deve ser removido (pelo admin, no
painel) e o encoding é apagado imediatamente. Não há cópia residual
do encoding em backup do sistema — se o operador fizer backup do
banco, o backup também deve ser tratado com o mesmo prazo (é
responsabilidade do operador, não do código).

## 5. Direitos do titular (art. 18) — como exercer

O titular pode pedir, a qualquer momento, ao operador do sistema:

1. **Confirmação e acesso** (I e II): confirmar se há cadastro e ver
   nome/data de cadastro (o encoding em si não é exibido — é um vetor
   numérico sem leitura humana direta).
2. **Correção** (III): corrigir o nome ou **recadastrar** a foto
   (remove-se o cadastro antigo e faz-se um novo).
3. **Anonimização, bloqueio ou eliminação** (IV): a eliminação é a
   remoção do cadastro no painel (`remover_usuario`), imediata.
4. **Revogação do consentimento** (IX): revogar implica eliminar o
   cadastro (sem ele, o acesso biométrico deixa de funcionar).

Não há encarregado (DPO) designado neste projeto — o **operador do
sistema é o controlador** e responde pelos pedidos (art. 41: o
encarregado deve ser indicado quando houver tratamento em escala;
para uso local/demonstração, o responsável é quem opera a instalação).

## 6. Segurança (arts. 46 e 49)

Medidas técnicas adotadas: ver `docs/THREAT-MODEL.md` (modelo de
ameaça STRIDE) e `SECURITY.md` (como reportar uma vulnerabilidade).
Em caso de incidente de segurança que possa acarretar risco aos
titulares, o operador deve comunicar a ANPD e os titulares conforme
o art. 48.

## 7. Transferência e compartilhamento

Os dados **não são compartilhados com terceiros** e **não saem da
máquina onde o sistema roda** (SQLite local; sem envio a nuvem, sem
analytics). A imagem Docker não leva banco nem `.env`; se o operador
montar um volume em `/app/instance`, os dados passam a viver nesse
volume — sob responsabilidade dele.
