"""Backend de rate limiting persistente em SQLite para o Flask-Limiter.

O ``limits`` (motor do Flask-Limiter) só traz backends em memória, Redis,
Memcached e MongoDB — nenhum baseado em arquivo. Como este projeto não tem
Redis (nem deve ganhar um só para o rate limiting), este módulo implementa
o contrato mínimo de ``limits.storage.Storage`` (estratégia de janela fixa)
sobre o SQLite da biblioteca padrão e o registra com o esquema ``sqlite``.
Assim ``storage_uri="sqlite:///caminho/limiter.db"`` funciona no ``Limiter``
sem nenhuma dependência nova — basta importar este módulo antes de criar o
``Limiter`` (o registro acontece na definição da classe).

Semântica (janela fixa, igual ao ``MemoryStorage`` do ``limits``):

- ``incr(chave, expiracao, quantidade)`` soma e devolve o contador; quando
  a chave não existe ou a janela expirou, a janela recomeça em 1.
- ``get`` devolve 0 para chave inexistente ou expirada (e a remove).
- ``get_expiry`` devolve o fim da janela (epoch, segundos).

Concorrência: cada operação abre sua própria conexão (``timeout=5``) e o
``incr`` usa ``BEGIN IMMEDIATE`` para serializar escritores; WAL ativado
para que leitores não bloqueiem escritores (o Docker roda 2 workers do
gunicorn). O arquivo vive em ``instance/limiter.db`` (mesma pasta do banco
principal, já coberta pelo ``.gitignore``) e sobrevive a reinícios — é
isso que torna o bloqueio de login persistente, ao contrário do contador
em memória (``routes.py: _tentativas_login``), mantido como segunda camada.
"""

import os
import sqlite3
import threading
import time
from urllib.parse import urlparse

from limits.storage.base import Storage

_SCHEMA = """
CREATE TABLE IF NOT EXISTS limiter (
    chave TEXT PRIMARY KEY,
    contador INTEGER NOT NULL,
    expira_em REAL NOT NULL
)
"""


def _caminho_do_uri(uri: str | None) -> str:
    """Extrai o caminho do arquivo de ``sqlite:///caminho/limiter.db``."""
    if not uri:
        raise ValueError("storage_uri sqlite://... é obrigatório")
    parsed = urlparse(uri)
    if parsed.scheme != "sqlite":
        raise ValueError(f"esquema inesperado em storage_uri: {parsed.scheme!r}")
    caminho = parsed.path
    if caminho.startswith("//"):  # sqlite:////absoluto -> //absoluto
        caminho = caminho[1:]
    if not caminho:
        raise ValueError("storage_uri sqlite://... sem caminho de arquivo")
    return os.path.abspath(caminho)


class SQLiteStorage(Storage):
    """Rate limiting com janela fixa, persistido num arquivo SQLite."""

    STORAGE_SCHEME = ["sqlite"]

    def __init__(self, uri: str | None = None, wrap_exceptions: bool = False, **options):
        self.path = _caminho_do_uri(uri)
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()
        super().__init__(uri, wrap_exceptions=wrap_exceptions, **options)

    @property
    def base_exceptions(self):
        return sqlite3.Error

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5.0, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(_SCHEMA)

    def incr(self, key: str, expiry: int, amount: int = 1) -> int:
        agora = time.time()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT contador, expira_em FROM limiter WHERE chave = ?",
                (key,),
            ).fetchone()
            if row is None or row[1] <= agora:
                contador = amount
                conn.execute(
                    "INSERT OR REPLACE INTO limiter (chave, contador, expira_em)"
                    " VALUES (?, ?, ?)",
                    (key, contador, agora + expiry),
                )
            else:
                contador = row[0] + amount
                conn.execute(
                    "UPDATE limiter SET contador = ? WHERE chave = ?",
                    (contador, key),
                )
            conn.commit()
            return contador

    def get(self, key: str) -> int:
        agora = time.time()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT contador, expira_em FROM limiter WHERE chave = ?",
                (key,),
            ).fetchone()
        if row is None:
            return 0
        if row[1] <= agora:
            self.clear(key)
            return 0
        return row[0]

    def get_expiry(self, key: str) -> float:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT expira_em FROM limiter WHERE chave = ?", (key,)
            ).fetchone()
        return row[0] if row else time.time()

    def check(self) -> bool:
        try:
            with self._connect() as conn:
                conn.execute("SELECT 1 FROM limiter LIMIT 1")
            return True
        except sqlite3.Error:
            return False

    def reset(self) -> int | None:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM limiter").fetchone()[0]
            conn.execute("DELETE FROM limiter")
            conn.commit()
            return total

    def clear(self, key: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM limiter WHERE chave = ?", (key,))
            conn.commit()
