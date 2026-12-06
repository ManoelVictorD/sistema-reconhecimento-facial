"""Funções utilitárias: logs, validação e processamento de imagem."""

import os
import uuid

from flask import has_request_context, request
from PIL import Image, UnidentifiedImageError
from PIL.Image import DecompressionBombError

from models import get_db_connection

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg"}
MAX_IMAGE_DIMENSION = 300  # px (maior lado, após o redimensionamento)

# Limite de bomba de descompressão: uma imagem muito comprimida pode
# expandir para gigapixels ao ser decodificada, antes mesmo de o
# face_recognition carregá-la. O limite de 16 MB do upload limita o
# arquivo, não os pixels decodificados. 50 MP é folgado para fotos de
# rosto (ex.: 8000×6250) e bem abaixo do padrão do Pillow (~179 MP).
MAX_IMAGE_PIXELS = 50_000_000
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


def registrar_log(tipo_operacao, status, detalhes="", usuario_id=None, nome_usuario=""):
    """Registra um evento em ``logs_acesso``.

    Nunca levanta exceção: uma falha de log não pode quebrar o fluxo
    principal da aplicação.
    """
    ip_origem = request.remote_addr if has_request_context() else None
    try:
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO logs_acesso
                    (data_hora, usuario_id, nome_usuario, tipo_operacao,
                     status, detalhes, ip_origem)
                VALUES
                    (datetime('now'), ?, ?, ?, ?, ?, ?)
                """,
                (usuario_id, nome_usuario, tipo_operacao, status, detalhes, ip_origem),
            )
            conn.commit()
    except Exception as exc:  # noqa: BLE001 - log nunca pode derrubar o app
        print(f"Erro ao registrar log: {exc}")


# Mapa extensão -> extensão (allowlist): a extensão do nome gerado vem
# daqui — string constante, nunca do nome enviado pelo usuário. É o que
# quebra o fluxo de dado do usuário até o caminho do arquivo (o CodeQL
# reconhece o mapa como sanitizador de path injection): sem ele, a
# extensão (texto do usuário) chegava ao os.path.join e ao foto.save.
# Espelha ALLOWED_EXTENSIONS — mudar um, mudar o outro.
_EXTENSAO_POR_NOME = {"jpg": "jpg", "jpeg": "jpeg", "png": "png"}


def arquivo_permitido(filename: str) -> bool:
    """Verifica a extensão do arquivo enviado (defesa em profundidade)."""
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def nome_arquivo_seguro(filename: str) -> str:
    """Gera um nome único e seguro para o upload.

    O nome original do usuário nunca é reutilizado: evita colisões entre
    uploads e elimina qualquer tentativa de path traversal.
    """
    extensao = _EXTENSAO_POR_NOME.get(
        filename.rsplit(".", 1)[1].lower() if "." in filename else ""
    )
    if extensao is None:
        raise ValueError("Formato não permitido.")
    return f"{uuid.uuid4().hex}.{extensao}"


def validar_imagem(caminho: str) -> None:
    """Confirma que o arquivo é de fato uma imagem válida.

    A extensão pode ser falsificada; só o conteúdo prova o tipo do arquivo.
    Levanta ``ValueError`` com mensagem amigável se não for uma imagem ou
    se ela exceder o limite de pixels (bomba de descompressão).
    """
    try:
        with Image.open(caminho) as img:
            # O tamanho vem do cabeçalho, sem decodificar os pixels.
            if img.size[0] * img.size[1] > MAX_IMAGE_PIXELS:
                raise ValueError(
                    "Imagem muito grande. Envie uma foto com até "
                    f"{MAX_IMAGE_PIXELS // 1_000_000} megapixels."
                )
            img.verify()
    except (UnidentifiedImageError, OSError, DecompressionBombError) as exc:
        raise ValueError("O arquivo enviado não é uma imagem válida.") from exc


def resize_image(caminho: str, tamanho: tuple = (MAX_IMAGE_DIMENSION, MAX_IMAGE_DIMENSION)):
    """Redimensiona a imagem preservando a proporção (sem distorcer o rosto).

    Converte para RGB (o ``face_recognition`` exige esse modo) e retorna
    uma imagem PIL pronta para uso. O arquivo original não é alterado.
    """
    with Image.open(caminho) as img:
        img = img.convert("RGB")
        img.thumbnail(tamanho, Image.LANCZOS)
        return img.copy()
