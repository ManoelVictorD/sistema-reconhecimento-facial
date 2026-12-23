"""Gate ESP-20 (2026-12-23): runbook de operacao completo."""
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
RUNBOOK = (RAIZ / "docs" / "RUNBOOK.md").read_text(encoding="utf-8")

SECOES = [
    "## Subida", "## Saude", "## Sintomas e primeiros sinais",
    "## Onde olhar: logs, métricas e health",
    "## Diagnóstico passo a passo", "## Mitigação", "## Rollback",
    "## Alerta por taxa de queima do orçamento de erro",
    "## Escalação", "## Pós-incidente",
]


def test_secoes_obrigatorias():
    for secao in SECOES:
        assert secao in RUNBOOK, secao


def test_rollback_slo_e_queima_numerica():
    assert "docs/ROLLBACK.md" in RUNBOOK
    assert "docs/SLO.md" in RUNBOOK
    for trecho in ("14,4x", "6x", "1 h", "5 min", "6 h", "30 min"):
        assert trecho in RUNBOOK, trecho
    assert "\u2014" not in RUNBOOK

def test_alcancavel_de_especialistas():
    esp = (RAIZ / "docs" / "ESPECIALISTAS.md").read_text(encoding="utf-8")
    assert "RUNBOOK.md" in esp
