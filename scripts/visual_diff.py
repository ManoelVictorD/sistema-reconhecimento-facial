#!/usr/bin/env python3
"""Regressao visual com baseline versionada (A85, 17/12/2026).

Compara os screenshots capturados pelo visual-qa-check.mjs contra
tests/visual-baselines/ (baseline versionada no repo), pixel a
pixel com Pillow: reprova se a fracao de pixels divergentes (diff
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
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINES = os.path.join(ROOT, "tests", "visual-baselines")
# Tolerancia: antialiasing/fonte entre runners muda pixels de borda;
# mudanca de layout/cor muda area grande. Limite medido na criacao
# das baselines (17/12): recaptura identica = 0%; limite 1% reprova
# deslocamento de bloco sem reprovar ruido de renderizacao.
MAX_DIVERGENTE = 0.01
TOLERANCIA_CANAL = 24


def divergencia(capturado, baseline):
    from PIL import Image

    a = Image.open(capturado).convert("RGB")
    b = Image.open(baseline).convert("RGB")
    if a.size != b.size:
        return None, f"dimensao {a.size} != baseline {b.size}"
    pa, pb = a.tobytes(), b.tobytes()
    total = a.size[0] * a.size[1]
    divergentes = 0
    for i in range(0, len(pa), 3):
        if (abs(pa[i] - pb[i]) > TOLERANCIA_CANAL
                or abs(pa[i + 1] - pb[i + 1]) > TOLERANCIA_CANAL
                or abs(pa[i + 2] - pb[i + 2]) > TOLERANCIA_CANAL):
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
