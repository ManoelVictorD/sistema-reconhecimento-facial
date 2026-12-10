"""Alvo de fuzzing A46: validação de imagem enviada pelo usuário.

O app alimenta o decodificador de imagem (Pillow) com o arquivo enviado
no cadastro/acesso — vetor real: o dlib já teve CVE de over-read via PNG
malicioso (ver requirements.txt). O alvo exercita `validar_imagem`
(decodifica + verifica) e `resize_image` (decodifica + converte) com
bytes arbitrários.

Exceções documentadas (únicas aceitas):
- ValueError: `validar_imagem` rejeita arquivo inválido ou grande demais.
- OSError (inclui UnidentifiedImageError): `resize_image` não embrulha
  o erro do Pillow para entrada inválida.
- PIL.Image.DecompressionBombError: bomba de descompressão em `resize_image`.
Qualquer outra exceção é um crash e falha o fuzzing.
"""

import os
import sys
import tempfile

import atheris

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL.Image import DecompressionBombError  # noqa: E402

from utils import resize_image, validar_imagem  # noqa: E402


def TestOneInput(data: bytes) -> None:
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
        tmp.write(data)
        caminho = tmp.name
    try:
        try:
            validar_imagem(caminho)
        except ValueError:
            pass
        try:
            resize_image(caminho)
        except (ValueError, OSError, DecompressionBombError):
            pass
    finally:
        os.unlink(caminho)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
