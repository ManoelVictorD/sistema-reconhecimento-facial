"""Testes antecipatórios (A109): combinatorial + metamórfico do redirect.

Combinatorial: variantes de destino externo (esquema, //, barra invertida,
codificado) sempre caem no padrão seguro. Metamórfico: acrescentar query
string a rota interna permitida não muda o destino resolvido.
"""
import pytest

from redirect_seguro import _destino_redirect_seguro


@pytest.mark.parametrize("destino", [
    "https://evil.example/", "//evil.example/", "///evil.example/",
    "/\\evil.example", "/%2Fevil.example", "/%5Cevil.example",
    "javascript:alert(1)", "", "evil.example",
])
def test_combinatorial_externo_sempre_padrao_seguro(destino):
    assert _destino_redirect_seguro(destino) == "/listar_usuarios"


@pytest.mark.parametrize("rota", ["/", "/acesso", "/cadastro", "/dashboard"])
def test_metamorfico_query_nao_muda_destino(rota):
    assert _destino_redirect_seguro(rota) == _destino_redirect_seguro(rota + "?next=//evil.example")
