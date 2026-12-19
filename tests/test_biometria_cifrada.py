"""A69 — regressão B4/B7 (auditoria quíntupla 14/12/2026).

O encoding facial (biometria, LGPD art. 11) era gravado como JSON em
texto puro no SQLite. Agora: AES-256-GCM com chave fora do banco
(BIOMETRIC_ENCRYPTION_KEY), cadastro falha fechado sem chave, linha
legada é migrada na inicialização e valor adulterado não decifra.
Hash não serve: o acesso compara por tolerância (distância).
"""

import base64
import json
import os

import pytest

import models


@pytest.fixture(autouse=True)
def _chave(monkeypatch):
    monkeypatch.setenv(
        "BIOMETRIC_ENCRYPTION_KEY",
        base64.urlsafe_b64encode(os.urandom(32)).decode(),
    )
    models._chave_biometrica_cache = None
    yield
    models._chave_biometrica_cache = None


ENCODING = [0.123456789] * 128


def test_roundtrip_e_formato():
    gravado = models.cifrar_encoding(ENCODING)
    assert gravado.startswith("v1:")
    assert "0.123456789" not in gravado
    assert models.decifrar_encoding(gravado) == ENCODING


def test_nonce_aleatorio_por_registro():
    assert models.cifrar_encoding(ENCODING) != models.cifrar_encoding(ENCODING)


def test_adulteracao_nao_decifra():
    gravado = models.cifrar_encoding(ENCODING)
    adulterado = gravado[:-4] + ("AAAA" if not gravado.endswith("AAAA") else "BBBB")
    from cryptography.exceptions import InvalidTag

    with pytest.raises(InvalidTag):
        models.decifrar_encoding(adulterado)


def test_sem_chave_falha_fechado(monkeypatch):
    monkeypatch.delenv("BIOMETRIC_ENCRYPTION_KEY")
    models._chave_biometrica_cache = None
    with pytest.raises(RuntimeError):
        models.cifrar_encoding(ENCODING)


def test_chave_curta_rejeitada(monkeypatch):
    monkeypatch.setenv(
        "BIOMETRIC_ENCRYPTION_KEY",
        base64.urlsafe_b64encode(os.urandom(16)).decode(),
    )
    models._chave_biometrica_cache = None
    with pytest.raises(RuntimeError):
        models.cifrar_encoding(ENCODING)


def test_migracao_de_legado_em_texto_puro(tmp_path, monkeypatch):
    monkeypatch.setattr(models, "DB_PATH", str(tmp_path / "teste.db"))
    monkeypatch.setattr(models, "INSTANCE_DIR", str(tmp_path))
    models.init_db()
    with models.get_db_connection() as conn:
        conn.execute(
            "INSERT INTO usuarios (nome, encoding_rosto) VALUES (?, ?)",
            ("Legado", json.dumps(ENCODING)),
        )
        conn.commit()
    models.init_db()  # segunda subida migra a linha legada
    with models.get_db_connection() as conn:
        gravado = conn.execute(
            "SELECT encoding_rosto FROM usuarios WHERE nome = 'Legado'"
        ).fetchone()["encoding_rosto"]
    assert gravado.startswith("v1:")
    assert models.decifrar_encoding(gravado) == ENCODING
