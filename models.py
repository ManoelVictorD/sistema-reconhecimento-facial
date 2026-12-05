"""Camada de persistência (SQLite).

Responsabilidades:
- Criar o diretório ``instance/`` quando necessário, para que a aplicação
  rode a partir de um clone limpo, sem arquivos gerados.
- Criar o schema (tabelas ``usuarios`` e ``logs_acesso``).
- Fornecer conexões com acesso por nome de coluna (``sqlite3.Row``).

Os vetores faciais (encodings) são armazenados como JSON (texto) — nunca
com ``eval`` — e representam dado pessoal sensível (biometria, LGPD art. 11).
"""

import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DB_PATH = os.path.join(INSTANCE_DIR, "banco_de_dados.db")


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
        conn.commit()
