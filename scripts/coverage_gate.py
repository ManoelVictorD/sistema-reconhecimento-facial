#!/usr/bin/env python3
"""Coverage gate sem dependencia nova (stdlib ``trace``).

Roda a suite pytest sob o tracer da stdlib, conta linhas executaveis
vs executadas nos modulos de producao e falha abaixo do limiar
(ratchet: o limiar so sobe). Elevacao 16/12/2026 — coverage sem
threshold era lacuna provada; nenhuma dependencia nova entra no lock.
Uso: python scripts/coverage_gate.py --min 70

Nota 17/12/2026: o gate vigente do CI e o coverage.py
(`coverage run` + `coverage report --fail-under=90`, .coveragerc).
Este gate stdlib permanece como ferramenta alternativa sem
dependencia, nao removido.
"""
import argparse
import os
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS = ["app.py", "routes.py", "models.py", "utils.py", "limiter_storage.py"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--min", type=float, required=True, dest="minimo")
    args = parser.parse_args()
    os.chdir(ROOT)
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    import pytest

    # settrace proprio (o trace.Trace ignora por NOME de modulo: um
    # "utils" de biblioteca visto antes apagaria o utils.py do repo).
    alvos = {os.path.join(ROOT, nome) for nome in TARGETS}
    counts = {}

    def tracer(frame, event, arg):
        if frame.f_code.co_filename in alvos:
            if event == "line":
                chave = (frame.f_code.co_filename, frame.f_lineno)
                counts[chave] = counts.get(chave, 0) + 1
            return tracer
        return None

    threading.settrace(tracer)
    sys.settrace(tracer)
    try:
        codigo = pytest.main(["tests/", "-q", "-p", "no:cacheprovider"])
    finally:
        sys.settrace(None)
        threading.settrace(None)
    if codigo != 0:
        print(f"coverage_gate: suite falhou (exit {codigo})")
        return int(codigo)
    total = executadas = 0
    for nome in TARGETS:
        caminho = os.path.join(ROOT, nome)
        fonte = open(caminho, encoding="utf-8").read()
        executaveis = set()
        pilha = [compile(fonte, caminho, "exec")]
        while pilha:
            code = pilha.pop()
            for _ini, _fim, linha in code.co_lines():
                if linha:
                    executaveis.add(linha)
            pilha.extend(c for c in code.co_consts if hasattr(c, "co_lines"))
        feitas = {ln for (fn, ln), n in counts.items()
                  if os.path.abspath(fn) == caminho and n > 0}
        exec_n = len(executaveis & feitas)
        pct = 100.0 * exec_n / len(executaveis) if executaveis else 100.0
        print(f"{nome}: {exec_n}/{len(executaveis)} linhas ({pct:.1f}%)")
        total += len(executaveis)
        executadas += exec_n
    pct_total = 100.0 * executadas / total if total else 0.0
    print(f"TOTAL: {executadas}/{total} ({pct_total:.1f}%) limiar={args.minimo:.1f}%")
    if pct_total < args.minimo:
        print("coverage_gate: ABAIXO DO LIMIAR")
        return 1
    print("coverage_gate: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
