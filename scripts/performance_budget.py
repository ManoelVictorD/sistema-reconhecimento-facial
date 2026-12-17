#!/usr/bin/env python3
"""Performance budget medido (A86, auditoria quintupla 17/12/2026).

Mede o tamanho gzip real dos assets servidos (static/) e dos
templates renderizaveis e reprova acima do budget. Ratchet sobre a
medicao de 17/12/2026: static gzip 17415 bytes (pico.min.css
10315 + style.css 5111 + tokens.css 1072 + script.js 917),
templates gzip 10174 bytes. Limites com margem de ~15%; so sobem
com justificativa, nunca automaticamente. Meta registrada:
static gzip <= 16 KiB (revisar pico.min.css so nas paginas admin).
"""
import gzip
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PERFORMANCE_BUDGET = {  # bytes gzip; budget que reprova o CI
    "static": 20 * 1024,
    "templates": 12 * 1024,
    "total": 30 * 1024,
}


def medido_gzip(pasta):
    total = 0
    for raiz, _dirs, arquivos in os.walk(os.path.join(ROOT, pasta)):
        for nome in sorted(arquivos):
            caminho = os.path.join(raiz, nome)
            with open(caminho, "rb") as fh:
                tamanho = len(gzip.compress(fh.read(), compresslevel=9))
            total += tamanho
            print(f"{os.path.relpath(caminho, ROOT)}: gzip {tamanho} bytes")
    return total


def main():
    valores = {pasta: medido_gzip(pasta) for pasta in ("static", "templates")}
    valores["total"] = valores["static"] + valores["templates"]
    print(f"performance budget medido (gzip): {valores}")
    print(f"performance budget limite (gzip): {PERFORMANCE_BUDGET}")
    falhas = [f"{k} {v} > {PERFORMANCE_BUDGET[k]}"
              for k, v in valores.items() if v > PERFORMANCE_BUDGET[k]]
    if falhas:
        print("BUDGET ESTOURADO: " + "; ".join(falhas))
        return 1
    print("OK: performance dentro do budget medido.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
