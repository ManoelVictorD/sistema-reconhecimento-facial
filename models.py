"""Camada de persistência (SQLite).

Responsabilidades:
- Criar o diretório ``instance/`` quando necessário, para que a aplicação
  rode a partir de um clone limpo, sem arquivos gerados.
- Criar o schema (tabelas ``usuarios`` e ``logs_acesso``).
- Fornecer conexões com acesso por nome de coluna (``sqlite3.Row``).

Os vetores faciais (encodings) são armazenados como JSON (texto) — nunca
com ``eval`` — e representam dado pessoal sensível (biometria, LGPD art. 11).

A tabela ``tokens_revogados`` é a blocklist de JWT (revogação no
logout, pente fino final 2026-12-06): guarda o ``jti`` do token e a
sua expiração; entradas expiradas são purgadas periodicamente por
``purgar_tokens_expirados`` (chamado pela limpeza periódica em
``app.py``).
"""

import os
import sqlite3
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DB_PATH = os.path.join(INSTANCE_DIR, "banco_de_dados.db")

# Retenção dos logs de acesso (LGPD): 180 dias. Passado o prazo, os logs
# são removidos por ``purgar_logs_antigos`` (chamado pela limpeza periódica
# em ``app.py``). Ver ``docs/privacidade-lgpd.md`` para a política completa
# (encodings: excluídos no ato da remoção do usuário, sem prazo residual).
RETENCAO_LOGS_DIAS = 180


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
                data_cadastro TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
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
        conn.commit()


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
