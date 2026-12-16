"""Camada de persistência (SQLite).

Responsabilidades:
- Criar o diretório ``instance/`` quando necessário, para que a aplicação
  rode a partir de um clone limpo, sem arquivos gerados.
- Criar o schema (tabelas ``usuarios`` e ``logs_acesso``).
- Fornecer conexões com acesso por nome de coluna (``sqlite3.Row``).

Os vetores faciais (encodings) representam dado pessoal sensível
(biometria, LGPD art. 11) e são gravados CIFRADOS em repouso
(AES-256-GCM, nonce aleatório por registro, chave fora do banco em
``BIOMETRIC_ENCRYPTION_KEY``) — nunca em texto puro, nunca com ``eval``
(auditoria quíntupla 14/12/2026, B4/B7). Hash não serve aqui: o acesso
compara o vetor por tolerância (distância), então a cifra precisa ser
reversível para quem tem a chave — e inútil para quem só tem o arquivo
do banco. Linhas legadas em JSON puro são migradas na inicialização
(``init_db``) quando a chave está configurada; sem chave, o cadastro
falha fechado em vez de gravar biometria em claro.

A tabela ``tokens_revogados`` é a blocklist de JWT (revogação no
logout, pente fino final 2026-12-06): guarda o ``jti`` do token e a
sua expiração; entradas expiradas são purgadas periodicamente por
``purgar_tokens_expirados`` (chamado pela limpeza periódica em
``app.py``).
"""

import base64
import binascii
import json
import os
import sqlite3
import time
import warnings

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DB_PATH = os.path.join(INSTANCE_DIR, "banco_de_dados.db")

# Retenção dos logs de acesso (LGPD): 180 dias. Passado o prazo, os logs
# são removidos por ``purgar_logs_antigos`` (chamado pela limpeza periódica
# em ``app.py``). Ver ``docs/privacidade-lgpd.md`` para a política completa
# (encodings: excluídos no ato da remoção do usuário, sem prazo residual).
RETENCAO_LOGS_DIAS = 180


# ---------------------------------------------------------------------------
# Cifra em repouso do encoding facial (B4/B7 — LGPD art. 11)
# ---------------------------------------------------------------------------
# Formato gravado: "v1:" + base64url(nonce[12] || AES-256-GCM(JSON)).
# A chave (32 bytes, base64url) vive SÓ no ambiente
# (BIOMETRIC_ENCRYPTION_KEY), nunca no banco nem no repositório. Perder a
# chave = encodings irrecuperáveis (recadastrar os usuários); vazar o
# arquivo .db sem a chave não expõe a biometria.
_PREFIXO_CIFRADO = "v1:"
_AAD_ENCODING = b"sistema-reconhecimento-facial:encoding_rosto:v1"
_chave_biometrica_cache: bytes | None = None


def _chave_biometrica() -> bytes:
    """Lê e valida BIOMETRIC_ENCRYPTION_KEY (32 bytes em base64url)."""
    global _chave_biometrica_cache
    if _chave_biometrica_cache is not None:
        return _chave_biometrica_cache
    bruto = os.environ.get("BIOMETRIC_ENCRYPTION_KEY", "").strip()
    if not bruto:
        raise RuntimeError(
            "BIOMETRIC_ENCRYPTION_KEY não definida: sem a chave o encoding "
            "facial não é gravado (falha fechada — biometria nunca em "
            "texto puro). Gere com: python -c \"import os,base64;"
            "print(base64.urlsafe_b64encode(os.urandom(32)).decode())\""
        )
    try:
        chave = base64.urlsafe_b64decode(bruto + "=" * (-len(bruto) % 4))
    except (binascii.Error, ValueError) as exc:
        raise RuntimeError("BIOMETRIC_ENCRYPTION_KEY inválida (base64url)") from exc
    if len(chave) != 32:
        raise RuntimeError(
            "BIOMETRIC_ENCRYPTION_KEY deve ter 32 bytes (AES-256) em base64url"
        )
    _chave_biometrica_cache = chave
    return chave


def cifrar_encoding(encoding: list) -> str:
    """Cifra o vetor facial para gravar em ``usuarios.encoding_rosto``."""
    nonce = os.urandom(12)
    texto = json.dumps([float(v) for v in encoding]).encode("utf-8")
    cifrado = AESGCM(_chave_biometrica()).encrypt(nonce, texto, _AAD_ENCODING)
    return _PREFIXO_CIFRADO + base64.urlsafe_b64encode(nonce + cifrado).decode("ascii")


def decifrar_encoding(valor: str) -> list:
    """Decifra o vetor gravado. Linha legada (JSON puro, pré-cifra) é
    aceita só para leitura/migração — ``init_db`` a recifra na subida
    quando a chave existe. Valor adulterado levanta exceção (GCM)."""
    if isinstance(valor, str) and valor.startswith(_PREFIXO_CIFRADO):
        dados = base64.urlsafe_b64decode(valor[len(_PREFIXO_CIFRADO):])
        nonce, cifrado = dados[:12], dados[12:]
        texto = AESGCM(_chave_biometrica()).decrypt(nonce, cifrado, _AAD_ENCODING)
        return json.loads(texto.decode("utf-8"))
    return json.loads(valor)


def _migrar_encodings_legados(conn: sqlite3.Connection) -> int:
    """Recifra linhas legadas em JSON puro. Sem chave: avisa e não toca
    (o cadastro novo continua falhando fechado). Devolve quantas migrou."""
    linhas = conn.execute(
        "SELECT id, encoding_rosto FROM usuarios WHERE encoding_rosto NOT LIKE ?",
        (_PREFIXO_CIFRADO + "%",),
    ).fetchall()
    if not linhas:
        return 0
    try:
        _chave_biometrica()
    except RuntimeError:
        warnings.warn(
            f"{len(linhas)} encoding(s) facial(is) legado(s) em texto puro "
            "e BIOMETRIC_ENCRYPTION_KEY ausente: defina a chave para migrar "
            "para cifra em repouso (LGPD art. 11).",
            stacklevel=2,
        )
        return 0
    for linha in linhas:
        conn.execute(
            "UPDATE usuarios SET encoding_rosto = ? WHERE id = ?",
            (cifrar_encoding(json.loads(linha["encoding_rosto"])), linha["id"]),
        )
    conn.commit()
    return len(linhas)


def _ensure_instance_dir() -> None:
    os.makedirs(INSTANCE_DIR, exist_ok=True)


def get_db_connection() -> sqlite3.Connection:
    """Abre uma conexão SQLite com acesso por nome de coluna."""
    _ensure_instance_dir()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    """Cria as tabelas do sistema, se ainda não existirem."""
    _ensure_instance_dir()
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                encoding_rosto TEXT NOT NULL,
                data_cadastro TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                consentimento_base_legal TEXT,
                consentimento_versao_termo TEXT,
                consentimento_em TEXT,
                foto_dhash TEXT
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS logs_acesso (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                data_hora TEXT NOT NULL,
                usuario_id INTEGER,
                nome_usuario TEXT,
                tipo_operacao TEXT CHECK(tipo_operacao IN ('CADASTRO', 'ACESSO', 'REMOCAO', 'AUTH')),
                status TEXT CHECK(status IN ('SUCESSO', 'FALHA', 'AVISO')),
                detalhes TEXT,
                ip_origem TEXT,
                FOREIGN KEY(usuario_id) REFERENCES usuarios(id)
            )
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_logs_data_hora "
            "ON logs_acesso(data_hora)"
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS tokens_revogados (
                jti TEXT PRIMARY KEY,
                exp REAL NOT NULL
            )
            """
        )
        # Migração idempotente: bancos antigos ganham as colunas de
        # consentimento (LGPD art. 11) sem perder cadastros.
        colunas = {row[1] for row in cursor.execute("PRAGMA table_info(usuarios)")}
        # DDL fixo por coluna (allowlist): nenhum identificador é
        # interpolado no SQL, então não há superfície de injeção.
        migracoes = {
            "consentimento_base_legal": (
                "ALTER TABLE usuarios ADD COLUMN consentimento_base_legal TEXT"
            ),
            "consentimento_versao_termo": (
                "ALTER TABLE usuarios ADD COLUMN consentimento_versao_termo TEXT"
            ),
            "consentimento_em": (
                "ALTER TABLE usuarios ADD COLUMN consentimento_em TEXT"
            ),
            # Anti-replay 16/12: dHash da foto de cadastro (hex).
            "foto_dhash": (
                "ALTER TABLE usuarios ADD COLUMN foto_dhash TEXT"
            ),
        }
        for coluna, ddl in migracoes.items():
            if coluna not in colunas:
                cursor.execute(ddl)
        conn.commit()
        _migrar_encodings_legados(conn)


def revogar_token(jti: str, exp: float) -> None:
    """Marca um JWT como revogado até a sua expiração (logout).

    O ``jti`` é o identificador único do token (ver ``routes.admin_login``)
    e ``exp`` é o timestamp Unix de expiração dele. Nunca levanta
    exceção: uma falha de revogação não pode quebrar o logout — o
    token continua válido, no máximo, até expirar (30 min).
    """
    if not jti or not exp:
        return
    try:
        with get_db_connection() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO tokens_revogados (jti, exp) "
                "VALUES (?, ?)",
                (str(jti), float(exp)),
            )
            conn.commit()
    except Exception:
        return


def token_revogado(jti: str) -> bool:
    """Devolve True quando o ``jti`` está na blocklist e ainda não expirou.

    Tokens sem ``jti`` (emitidos antes da blocklist existir) não são
    encontrados aqui — eles expiram sozinhos em, no máximo, 30 min.
    Nunca levanta exceção: em caso de falha, trata como "não revogado"
    (o comportamento anterior) em vez de derrubar a rota protegida.
    """
    if not jti:
        return False
    try:
        with get_db_connection() as conn:
            linha = conn.execute(
                "SELECT 1 FROM tokens_revogados WHERE jti = ? AND exp > ?",
                (str(jti), time.time()),
            ).fetchone()
            return linha is not None
    except Exception:
        return False


def purgar_tokens_expirados() -> int:
    """Remove da blocklist os tokens já expirados (higiene da tabela).

    Devolve quantos registros foram removidos. Nunca levanta exceção.
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.execute(
                "DELETE FROM tokens_revogados WHERE exp <= ?",
                (time.time(),),
            )
            conn.commit()
            return cursor.rowcount
    except Exception:
        return 0


def purgar_logs_antigos(dias: int = RETENCAO_LOGS_DIAS) -> int:
    """Remove os logs de acesso mais antigos que ``dias``.

    Execução da política de retenção (LGPD, art. 15/16 — ver
    ``docs/privacidade-lgpd.md``). Devolve quantos logs foram removidos.
    Nunca levanta exceção: uma falha de retenção não pode quebrar o fluxo
    principal da aplicação.
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.execute(
                "DELETE FROM logs_acesso "
                "WHERE data_hora < datetime('now', ?)",
                (f"-{int(dias)} days",),
            )
            conn.commit()
            return cursor.rowcount
    except Exception:
        return 0
