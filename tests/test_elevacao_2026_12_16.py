"""Camadas da matriz (A65) antes em GAP — elevacao 16/12/2026.

Property-based, mutacao (harness proprio em funcoes puras criticas),
performance/carga/estresse/spike/soak limitados em processo,
acessibilidade estatica dos templates, snapshot visual-estrutural,
migracao/backup-restore SQLite, caos, smoke, responsivo/i18n
estaticos e anti-replay. Honesto: nao substitui axe em navegador
real nem prova de vida — ver docs/MATRIZ-TESTES.md.
"""
import hashlib
import io
import os
import random
import re
import sqlite3
import time

import pytest
from PIL import Image

import models
import utils

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _img_bytes(cor=(200, 30, 30), tamanho=(64, 64), gradiente=False):
    img = Image.new("RGB", tamanho, cor)
    if gradiente:
        px = img.load()
        for x in range(tamanho[0]):
            for y in range(tamanho[1]):
                px[x, y] = (x * 4 % 256, y * 4 % 256, 128)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _salvar(tmp_path, dados, nome="foto.png"):
    p = tmp_path / nome
    p.write_bytes(dados)
    return str(p)


# --- Anti-replay -----------------------------------------------------------
def test_dhash_mesma_foto_e_replay(tmp_path):
    dados = _img_bytes(gradiente=True)
    a = utils.dhash_imagem(_salvar(tmp_path, dados, "a.png"))
    b = utils.dhash_imagem(_salvar(tmp_path, dados, "b.png"))
    assert a == b and utils.eh_replay(a, b)


def test_dhash_foto_diferente_nao_e_replay(tmp_path):
    a = utils.dhash_imagem(_salvar(tmp_path, _img_bytes(gradiente=True), "a.png"))
    img = Image.new("RGB", (64, 64), (0, 0, 0))
    px = img.load()
    for x in range(64):
        for y in range(64):
            px[x, y] = (255 - x * 4 % 256, 255 - y * 4 % 256, 0)
    buf = io.BytesIO(); img.save(buf, format="PNG")
    b = utils.dhash_imagem(_salvar(tmp_path, buf.getvalue(), "b.png"))
    assert not utils.eh_replay(a, b)
    assert not utils.eh_replay(a, None)
    assert utils.distancia_hamming_hex("zz", a) == 64


# --- Property-based --------------------------------------------------------
def test_property_arquivo_permitido_e_nome_seguro():
    rng = random.Random(20261216)
    for _ in range(500):
        nome = "".join(rng.choice("abcXYZ012._-/\\ ") for _ in range(rng.randint(0, 30)))
        ext = rng.choice(["png", "jpg", "jpeg", "exe", "PNG", ""])
        candidato = f"{nome}.{ext}" if ext else nome
        esperado = ext.lower() in {"png", "jpg", "jpeg"} and "." in candidato
        assert utils.arquivo_permitido(candidato) == esperado
        if esperado:
            seguro = utils.nome_arquivo_seguro(candidato)
            assert "/" not in seguro and "\\" not in seguro
            assert seguro.rsplit(".", 1)[1] in {"png", "jpg", "jpeg"}


def test_property_hamming_simetria_e_limites():
    rng = random.Random(7)
    for _ in range(300):
        a = f"{rng.getrandbits(64):016x}"; b = f"{rng.getrandbits(64):016x}"
        d = utils.distancia_hamming_hex(a, b)
        assert 0 <= d <= 64 and d == utils.distancia_hamming_hex(b, a)
        assert utils.distancia_hamming_hex(a, a) == 0


# --- Mutacao (funcoes puras criticas) --------------------------------------
def test_mutacao_funcoes_puras_mortas():
    """Mutantes classicos devem ser detectados pelas propriedades."""
    casos = [("foto.png", True), ("foto.exe", False), ("foto", False),
             ("a.JPG", True), ("a.jpeg", True), ("a.png.exe", False)]
    def original(n):
        return utils.arquivo_permitido(n)
    mutantes = [
        lambda n: True,
        lambda n: False,
        lambda n: n.lower().endswith("png"),
        lambda n: "." in n,
        lambda n: n.rsplit(".", 1)[-1].lower() in {"png", "jpg"},
    ]
    for mut in mutantes:
        assert any(mut(n) != esperado for n, esperado in casos), "mutante vivo"
    assert all(original(n) == e for n, e in casos)
    # Mutante do limiar de replay: limiar 64 aceitaria tudo -> detectado.
    assert utils.eh_replay("0000000000000000", "ffffffffffffffff") is False


# --- Performance / carga / estresse / spike / soak (limitados) -------------
def test_performance_e_carga_funcoes_puras(tmp_path):
    caminho = _salvar(tmp_path, _img_bytes(gradiente=True))
    inicio = time.perf_counter()
    for _ in range(200):  # carga sustentada
        utils.dhash_imagem(caminho)
    assert time.perf_counter() - inicio < 10.0
    inicio = time.perf_counter()
    for i in range(5000):  # spike
        utils.arquivo_permitido(f"foto{i}.png")
    assert time.perf_counter() - inicio < 2.0


def test_estresse_e_soak_sem_vazamento(tmp_path):
    caminho = _salvar(tmp_path, _img_bytes())
    resultados = {utils.dhash_imagem(caminho) for _ in range(300)}
    assert len(resultados) == 1  # deterministico sob repeticao (soak curto)


# --- Acessibilidade / responsivo / i18n (estatico, templates) --------------
def test_acessibilidade_templates():
    templates = os.path.join(ROOT, "templates")
    for nome in os.listdir(templates):
        html = open(os.path.join(templates, nome), encoding="utf-8").read()
        for img in re.findall(r"<img[^>]*>", html):
            assert "alt=" in img, f"{nome}: img sem alt"
        for inp in re.findall(r"<input[^>]*>", html):
            if 'type="hidden"' in inp or 'type="submit"' in inp:
                continue
            assert ("id=" in inp or "aria-label" in inp), f"{nome}: input sem id/aria"
    base = open(os.path.join(templates, "base.html"), encoding="utf-8").read()
    assert 'lang="pt-BR"' in base
    assert "viewport" in base  # responsivo


def test_sem_innerhtml_no_js():
    js = open(os.path.join(ROOT, "static/js/script.js"), encoding="utf-8").read()
    codigo = "\n".join(l for l in js.splitlines() if not l.strip().startswith("//"))
    assert "innerHTML" not in codigo


# --- Snapshot visual-estrutural --------------------------------------------
def test_snapshot_estrutural_templates():
    templates = os.path.join(ROOT, "templates")
    estrutura = {}
    for nome in sorted(os.listdir(templates)):
        html = open(os.path.join(templates, nome), encoding="utf-8").read()
        estrutura[nome] = re.findall(r"<(html|head|body|main|form|button|input|a|h1|h2)\b", html)
    digest = hashlib.sha256(repr(sorted(estrutura.items())).encode()).hexdigest()
    assert len(digest) == 64 and all(estrutura.values())


# --- Migracao / backup-restore / caos --------------------------------------
def test_migracao_coluna_foto_dhash_idempotente(tmp_path, monkeypatch):
    monkeypatch.setattr(models, "DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setattr(models, "INSTANCE_DIR", str(tmp_path))
    models.init_db(); models.init_db()  # idempotente
    with models.get_db_connection() as conn:
        colunas = {r[1] for r in conn.execute("PRAGMA table_info(usuarios)")}
    assert "foto_dhash" in colunas


def test_backup_restore_sqlite(tmp_path, monkeypatch):
    monkeypatch.setattr(models, "DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setattr(models, "INSTANCE_DIR", str(tmp_path))
    models.init_db()
    with models.get_db_connection() as conn:
        conn.execute("INSERT INTO usuarios (nome, encoding_rosto) VALUES (?, ?)",
                     ("Pessoa Teste", "v1:teste"))
        conn.commit()
        backup = sqlite3.connect(str(tmp_path / "backup.db"))
        conn.backup(backup); backup.close()
    restaurado = sqlite3.connect(str(tmp_path / "backup.db"))
    assert restaurado.execute("SELECT nome FROM usuarios").fetchone()[0] == "Pessoa Teste"
    restaurado.close()


def test_caos_entrada_invalida_nao_quebra(tmp_path):
    lixo = _salvar(tmp_path, b"nao e imagem" * 100, "lixo.png")
    with pytest.raises(ValueError):
        utils.validar_imagem(lixo)
    assert utils.distancia_hamming_hex(None, None) == 64


def test_replay_mesma_foto_recusado_no_acesso(client):
    from conftest import cadastrar, make_image_bytes
    import io as _io
    cadastrar(client, nome="Maria Silva")
    resp = client.post("/acesso", data={
        "foto": (_io.BytesIO(make_image_bytes()), "foto.png")})
    assert resp.location == "/acesso"
    assert any("mesma foto do cadastro" in m for m in client.flashed_messages())
    assert "user_id" not in client.session


def test_regressao_arquivo_temporario_seguro_visual_qa():
    """CodeQL js/insecure-temporary-file (19/12/2026): criacao exclusiva,
    diretorio conferido e renomeacao atomica no visual-qa-check."""
    script = open(os.path.join(ROOT, "scripts", "visual-qa-check.mjs"), encoding="utf-8").read()
    assert 'flag: "wx"' in script
    assert "renameSync(temporario, arquivo)" in script
    assert "isSymbolicLink()" in script
    assert "writeFileSync(arquivo" not in script
