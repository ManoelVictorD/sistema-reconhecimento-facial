#!/usr/bin/env python3
"""Regressao visual com baseline versionada (A85, 17/12/2026).

Compara os screenshots capturados pelo visual-qa-check.mjs contra
tests/visual-baselines/ (baseline versionada no repo), pixel a
pixel com decodificador PNG so da biblioteca padrao (zlib/struct;
o Pillow saiu deste script em 2026-12-21 por causa da
CVE-2026-137940 na 13.0.0, sem versao corrigida, mas segue no
runtime do app em utils.py): reprova se a fracao de pixels
divergentes (diff
por canal acima da tolerancia de antialiasing) passar do limite, ou
se dimensao/baseline faltar. Atualizar baseline so com revisao
visual dos screenshots novos. A baseline e renderizada no ambiente
do CI (ubuntu + Chrome do runner): fonte de outra maquina desloca
o layout e reprova sem defeito real (provado 17/12: diff local x CI
de 1,8% a 30,9%). Atualizar = baixar o artefato srf-visual-qa do
job qa-visual, olhar cada imagem e commitar sobre a baseline.

Uso: python scripts/visual_diff.py --captured DIR [--update]
"""
import argparse
import binascii
import os
import shutil
import struct
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINES = os.path.join(ROOT, "tests", "visual-baselines")
# Tolerancia: antialiasing/fonte entre runners muda pixels de borda;
# mudanca de layout/cor muda area grande. Limite medido na criacao
# das baselines (17/12): recaptura identica = 0%; limite 1% reprova
# deslocamento de bloco sem reprovar ruido de renderizacao.
MAX_DIVERGENTE = 0.01
TOLERANCIA_CANAL = 24


_ASSINATURA_PNG = b"\x89PNG\r\n\x1a\n"
_CANAIS_POR_TIPO = {2: 3, 6: 4}  # RGB e RGBA, os tipos que o Playwright emite


def _decodificar_png(dados: bytes) -> tuple[int, int, int, bytes]:
    """Decodifica PNG RGB/RGBA de 8 bits sem entrelaçamento.

    Retorna (largura, altura, canais, pixels) com os pixels crus
    linha a linha, já sem os filtros PNG 0-4. Qualquer outro formato
    (paleta, cinza, 16 bits, entrelaçado) é rejeitado com erro claro:
    screenshot do Playwright e baseline versionada são sempre RGB
    ou RGBA de 8 bits, e formato inesperado não pode passar em
    silêncio por uma comparação errada.
    """
    if dados[:8] != _ASSINATURA_PNG:
        raise ValueError("não é um PNG (assinatura inválida)")
    largura = altura = canais = None
    comprimido = bytearray()
    posicao = 8
    while posicao + 8 <= len(dados):
        tamanho, tipo = struct.unpack(">I4s", dados[posicao : posicao + 8])
        corpo = dados[posicao + 8 : posicao + 8 + tamanho]
        if len(corpo) != tamanho:
            raise ValueError(f"PNG truncado no bloco {tipo!r}")
        crc = dados[posicao + 8 + tamanho : posicao + 12 + tamanho]
        if len(crc) != 4 or struct.unpack(">I", crc)[0] != binascii.crc32(tipo + corpo):
            raise ValueError(f"PNG com CRC inválido no bloco {tipo!r}")
        if tipo == b"IHDR":
            largura, altura, bits, tipo_cor, compressao, filtro, entrelace = (
                struct.unpack(">IIBBBBB", corpo)
            )
            if bits != 8 or tipo_cor not in _CANAIS_POR_TIPO:
                raise ValueError(
                    f"PNG fora do suportado: {bits} bits, tipo de cor {tipo_cor} "
                    "(esperado RGB/RGBA de 8 bits)"
                )
            if compressao != 0 or filtro != 0 or entrelace != 0:
                raise ValueError(
                    "PNG fora do suportado: compressão, filtro ou "
                    "entrelaçamento não padrão"
                )
            canais = _CANAIS_POR_TIPO[tipo_cor]
        elif tipo == b"IDAT":
            comprimido += corpo
        elif tipo == b"IEND":
            break
        posicao += 12 + tamanho
    if largura is None or altura is None or canais is None or not comprimido:
        raise ValueError("PNG sem IHDR ou sem IDAT")
    passo = largura * canais
    esperado = altura * (passo + 1)
    # Teto no tamanho descomprimido: o esperado é conhecido pelo IHDR,
    # então nada além dele é aceito (sem bomba de descompressão).
    descompressor = zlib.decompressobj()
    bruto = descompressor.decompress(bytes(comprimido), esperado + 1)
    if len(bruto) != esperado or not descompressor.eof or descompressor.unused_data:
        raise ValueError(
            f"PNG com {len(bruto)} bytes de pixels, esperado {esperado}"
        )
    pixels = bytearray(altura * passo)
    anterior = bytearray(passo)
    for linha_indice in range(altura):
        inicio = linha_indice * (passo + 1)
        filtro = bruto[inicio]
        linha = bytearray(bruto[inicio + 1 : inicio + 1 + passo])
        if filtro == 0:
            pass
        elif filtro == 1:  # Sub: soma o pixel reconstruído à esquerda
            for i in range(canais, passo):
                linha[i] = (linha[i] + linha[i - canais]) & 0xFF
        elif filtro == 2:  # Up: soma o pixel da linha anterior
            for i in range(passo):
                linha[i] = (linha[i] + anterior[i]) & 0xFF
        elif filtro == 3:  # Average: média de esquerda e acima
            for i in range(passo):
                esquerda = linha[i - canais] if i >= canais else 0
                linha[i] = (linha[i] + ((esquerda + anterior[i]) >> 1)) & 0xFF
        elif filtro == 4:  # Paeth
            for i in range(passo):
                esquerda = linha[i - canais] if i >= canais else 0
                acima = anterior[i]
                diagonal = anterior[i - canais] if i >= canais else 0
                estimativa = esquerda + acima - diagonal
                dist_esquerda = abs(estimativa - esquerda)
                dist_acima = abs(estimativa - acima)
                dist_diagonal = abs(estimativa - diagonal)
                if dist_esquerda <= dist_acima and dist_esquerda <= dist_diagonal:
                    preditor = esquerda
                elif dist_acima <= dist_diagonal:
                    preditor = acima
                else:
                    preditor = diagonal
                linha[i] = (linha[i] + preditor) & 0xFF
        else:
            raise ValueError(f"filtro PNG desconhecido: {filtro}")
        pixels[linha_indice * passo : (linha_indice + 1) * passo] = linha
        anterior = linha
    return largura, altura, canais, bytes(pixels)


def divergencia(capturado, baseline):
    with open(capturado, "rb") as arquivo:
        dados_a = arquivo.read()
    with open(baseline, "rb") as arquivo:
        dados_b = arquivo.read()
    largura_a, altura_a, canais_a, pixels_a = _decodificar_png(dados_a)
    largura_b, altura_b, canais_b, pixels_b = _decodificar_png(dados_b)
    if (largura_a, altura_a) != (largura_b, altura_b):
        return None, (
            f"dimensao {(largura_a, altura_a)} "
            f"!= baseline {(largura_b, altura_b)}"
        )
    total = largura_a * altura_a
    divergentes = 0
    for indice in range(total):
        base_a = indice * canais_a
        base_b = indice * canais_b
        # Alfa ignorado, como no convert("RGB") anterior; mesmo
        # limiar de antes: qualquer canal acima da tolerancia.
        if (
            abs(pixels_a[base_a] - pixels_b[base_b]) > TOLERANCIA_CANAL
            or abs(pixels_a[base_a + 1] - pixels_b[base_b + 1])
            > TOLERANCIA_CANAL
            or abs(pixels_a[base_a + 2] - pixels_b[base_b + 2])
            > TOLERANCIA_CANAL
        ):
            divergentes += 1
    return divergentes / total, f"{divergentes}/{total} pixels divergentes"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--captured", required=True)
    parser.add_argument("--update", action="store_true",
                        help="copia capturas sobre a baseline (revisao visual antes)")
    args = parser.parse_args()
    os.makedirs(BASELINES, exist_ok=True)
    capturas = sorted(f for f in os.listdir(args.captured) if f.endswith(".png"))
    # Baseline cobre acesso+cadastro nos 3 viewports (telas-chave);
    # demais capturas sao evidencia do QA, nao baseline.
    alvo = [f for f in capturas if f.startswith(("acesso-", "cadastro-"))]
    if not alvo:
        print("visual_diff: nenhuma captura acesso/cadastro encontrada")
        return 1
    falhas = 0
    for nome in alvo:
        capturado = os.path.join(args.captured, nome)
        baseline = os.path.join(BASELINES, nome)
        if args.update:
            shutil.copyfile(capturado, baseline)
            print(f"baseline atualizada: {nome}")
            continue
        if not os.path.isfile(baseline):
            print(f"FALHA {nome}: baseline ausente em tests/visual-baselines/")
            falhas += 1
            continue
        fracao, detalhe = divergencia(capturado, baseline)
        ok = fracao is not None and fracao <= MAX_DIVERGENTE
        print(f"{'OK  ' if ok else 'FALHA'} {nome}: diff={fracao if fracao is None else round(fracao * 100, 3)}% ({detalhe}) limite={MAX_DIVERGENTE * 100}%")
        if not ok:
            falhas += 1
    if falhas:
        print(f"visual regression NAO PASSA: {falhas} baseline(s) divergente(s)")
        return 1
    print("OK: visual regression dentro da tolerancia da baseline versionada.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
