#!/usr/bin/env python3
"""Mutacao dirigida com break (A83, auditoria quintupla 17/12/2026).

Aplica mutantes reais no codigo de producao (utils.py: validacao de
arquivo/imagem e anti-replay biometrico), um por vez numa copia
temporaria do repo, e roda os testes-alvo: mutante vivo (suite
verde com o defeito) derruba o score. O limiar `break` vive em
mutation.config.yml e reprova abaixo dele. Agendado semanalmente
em .github/workflows/mutation.yml (+ workflow_dispatch); mutante
sobrevivente vira teste novo na mesma passada.

Nenhum dado real: a suite usa apenas imagens sinteticas de teste.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (nome, arquivo, trecho original, trecho mutado, testes-alvo -k)
MUTANTES = [
    ("allowlist aceita gif", "utils.py",
     'ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg"}',
     'ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif"}',
     "property_arquivo or arquivo_permitido or upload"),
    ("extensao case-sensitive", "utils.py",
     "filename.rsplit(\".\", 1)[1].lower() in ALLOWED_EXTENSIONS",
     "filename.rsplit(\".\", 1)[1] in ALLOWED_EXTENSIONS",
     "property_arquivo"),
    ("limiar replay frouxo", "utils.py",
     "DHASH_LIMIAR_REPLAY = 4",
     "DHASH_LIMIAR_REPLAY = 64",
     "dhash or replay"),
    ("replay invertido", "utils.py",
     "if distancia_hamming_hex(a, b) > DHASH_LIMIAR_REPLAY:",
     "if distancia_hamming_hex(a, b) < DHASH_LIMIAR_REPLAY:",
     "dhash or replay"),
    ("hamming invalido vira zero", "utils.py",
     "    except (TypeError, ValueError):\n        return 64",
     "    except (TypeError, ValueError):\n        return 0",
     "hamming or caos"),
    ("sem cadastro vira replay", "utils.py",
     "    if not dhash_cadastro:\n        return False",
     "    if not dhash_cadastro:\n        return True",
     "dhash or replay"),
    ("nome seguro aceita formato proibido", "utils.py",
     '        raise ValueError("Formato não permitido.")',
     '        return f"{uuid.uuid4().hex}.bin"',
     "property_arquivo or nome_seguro"),
    ("dhash compara invertido", "utils.py",
     "1 if pixels[base + coluna] > pixels[base + coluna + 1] else 0",
     "1 if pixels[base + coluna] < pixels[base + coluna + 1] else 0",
     "dhash or replay"),
]

IGNORAR = shutil.ignore_patterns(
    ".git", "node_modules", "qa-dist", "__pycache__", ".pytest_cache",
    "visual-qa-artifacts", "fotos", "instance", "*.db",
)


def limiar_break():
    texto = open(os.path.join(ROOT, "mutation.config.yml"), encoding="utf-8").read()
    m = re.search(r"^break:\s*(\d+(?:\.\d+)?)", texto, re.M)
    if not m:
        raise SystemExit("mutation.config.yml sem 'break: <score>'")
    return float(m.group(1))


def main():
    break_score = limiar_break()
    mortos = 0
    for nome, arquivo, original, mutado, alvo in MUTANTES:
        with tempfile.TemporaryDirectory(prefix="mutacao-srf-") as tmp:
            copia = os.path.join(tmp, "repo")
            shutil.copytree(ROOT, copia, ignore=IGNORAR)
            caminho = os.path.join(copia, arquivo)
            fonte = open(caminho, encoding="utf-8").read()
            if fonte.count(original) != 1:
                print(f"ERRO {nome}: trecho original nao encontrado 1x em {arquivo}")
                return 2
            with open(caminho, "w", encoding="utf-8") as fh:
                fh.write(fonte.replace(original, mutado))
            resultado = subprocess.run(  # noqa: S603 - argv fixo, sem shell
                [sys.executable, "-m", "pytest", "tests/", "-q",
                 "-p", "no:cacheprovider", "-k", alvo],
                cwd=copia, capture_output=True, text=True, timeout=600,
            )
            morto = resultado.returncode != 0
            mortos += morto
            print(f"{'MORTO ' if morto else 'VIVO  '} {nome} "
                  f"(pytest -k '{alvo}' exit={resultado.returncode})")
            if not morto:
                print(resultado.stdout[-2000:])
    score = 100.0 * mortos / len(MUTANTES)
    print(f"mutation score: {mortos}/{len(MUTANTES)} = {score:.1f}% (break: {break_score:.1f}%)")
    if score < break_score:
        print("MUTACAO NAO PASSA: score abaixo do break — mutante vivo vira teste.")
        return 1
    print("OK: mutacao acima do break.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
