"""Regressoes dos mutantes vivos da mutacao dirigida (A83, 17/12/2026).

scripts/mutation_check.py achou 3 mutantes vivos; cada um virou
teste aqui (mutante sobrevivente vira teste na mesma passada):
limiar de replay frouxo, nome seguro aceitando formato proibido e
dHash com comparacao invertida. Imagens 100% sinteticas.
"""
import io

import pytest
from PIL import Image

import utils


def test_replay_limiar_distancia_media_nao_e_replay():
    # Distancia de Hamming 64 (maxima) com mesma cor: nao e replay.
    # Com o limiar mutado para 64, passaria como replay.
    acesso = "0000000000000000:888"
    cadastro = "ffffffffffffffff:888"
    assert utils.distancia_hamming_hex(acesso.split(":")[0],
                                       cadastro.split(":")[0]) == 64
    assert not utils.eh_replay(acesso, cadastro)
    # Distancia 5 (logo acima do limiar 4) tambem nao e replay.
    quase = "000000000000001f:888"  # 5 bits ligados
    assert not utils.eh_replay(quase, acesso)
    # Distancia 4 (no limiar) com mesma cor e replay.
    no_limiar = "000000000000000f:888"
    assert utils.eh_replay(no_limiar, acesso)


def test_nome_seguro_recusa_formato_proibido():
    for nome in ("foto.gif", "foto.exe", "foto", "foto.png.exe", ".svg"):
        with pytest.raises(ValueError):
            utils.nome_arquivo_seguro(nome)
    assert utils.nome_arquivo_seguro("foto.JPG").endswith(".jpg")


def test_dhash_gradiente_crescente_bits_zero(tmp_path):
    # Gradiente horizontal crescente: cada pixel e menor que o
    # vizinho da direita, entao todos os bits do dHash sao 0.
    # Com a comparacao invertida (mutante), viriam todos 1.
    img = Image.new("RGB", (90, 80))
    px = img.load()
    for x in range(90):
        for y in range(80):
            px[x, y] = (x * 2, x * 2, x * 2)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    caminho = tmp_path / "gradiente.png"
    caminho.write_bytes(buf.getvalue())
    dhash, _, _cor = utils.dhash_imagem(str(caminho)).partition(":")
    assert dhash == "0000000000000000"
