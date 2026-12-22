"""Funções utilitárias: logs, validação e processamento de imagem."""

import hashlib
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
            # Formato real pelo conteudo, nao pela extensao: TIFF (ou
            # qualquer outro formato) renomeado para .png nao entra.
            # Fecha a superficie do CVE-2026-137940 do Pillow, cuja
            # imagem modo "I" vem de TIFF artesanal (excecao E2).
            if img.format not in {"PNG", "JPEG"}:
                raise ValueError("Formato de imagem não permitido. Envie PNG ou JPEG.")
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


# ---------------------------------------------------------------------------
# Anti-replay (mitigacao honesta de liveness, elevacao 16/12/2026)
# ---------------------------------------------------------------------------
# Sem prova de vida real (camera/desafio), quem tem a foto do cadastro
# poderia reenviá-la. O dHash perceptual da foto de cadastro fica no
# banco (hex, 64 bits — nao e a foto nem o encoding) e o acesso com
# imagem identica/quase identica (distancia de Hamming <= limiar) e
# recusado: e preciso uma foto NOVA. Isto NAO e liveness: foto
# diferente da mesma pessoa (ex.: outra foto frontal) ainda passa —
# o aviso na interface permanece. Reduz replay do arquivo/foto exata.
DHASH_LIMIAR_REPLAY = 4


def dhash_imagem(caminho: str) -> str:
    """Fingerprint anti-replay: dHash 64 bits + cor media quantizada.

    Formato ``<dhash16hex>:<rgb12bits>``. A cor media evita colisao de
    imagens solidas de cores diferentes (dHash identico)."""
    with Image.open(caminho) as img:
        rgb = img.convert("RGB").resize((1, 1), Image.LANCZOS).tobytes()
        cinza = img.convert("L").resize((9, 8), Image.LANCZOS)
        pixels = cinza.tobytes()  # bytes 0-255, sem deprecacao do getdata
    bits = 0
    for linha in range(8):
        base = linha * 9
        for coluna in range(8):
            bits = (bits << 1) | (1 if pixels[base + coluna] > pixels[base + coluna + 1] else 0)
    return f"{bits:016x}:{(rgb[0]>>4)<<8 | (rgb[1]>>4)<<4 | (rgb[2]>>4):03x}"


def distancia_hamming_hex(a: str, b: str) -> int:
    """Distancia de Hamming entre dois dHash hex; entrada invalida = 64."""
    try:
        return bin(int(a, 16) ^ int(b, 16)).count("1")
    except (TypeError, ValueError):
        return 64


def eh_replay(dhash_acesso: str, dhash_cadastro: str | None) -> bool:
    """True se a foto de acesso e (quase) a mesma do cadastro."""
    if not dhash_cadastro:
        return False
    a, _, cor_a = dhash_acesso.partition(":")
    b, _, cor_b = dhash_cadastro.partition(":")
    if distancia_hamming_hex(a, b) > DHASH_LIMIAR_REPLAY:
        return False
    if cor_a and cor_b:
        try:
            ca, cb = int(cor_a, 16), int(cor_b, 16)
        except ValueError:
            return True
        canais_a = ((ca >> 8) & 15, (ca >> 4) & 15, ca & 15)
        canais_b = ((cb >> 8) & 15, (cb >> 4) & 15, cb & 15)
        if any(abs(x - y) > 1 for x, y in zip(canais_a, canais_b)):
            return False
    return True


def fingerprint_bytes(dados: bytes) -> str:
    """SHA-256 hex (uso em testes/snapshot; nao guarda dado biometrico)."""
    return hashlib.sha256(dados).hexdigest()
