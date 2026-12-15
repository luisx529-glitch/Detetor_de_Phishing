"""RF1 e RF2 — validação do formato do URL."""

import ipaddress
import re
from urllib.parse import urlsplit

TAMANHO_MAXIMO = 2048
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$", re.IGNORECASE)
_TLD = re.compile(r"^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$", re.IGNORECASE)


class URLInvalido(ValueError):
    """Erro com uma mensagem pronta a mostrar ao utilizador."""


def _host_valido(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    partes = host.rstrip(".").split(".")
    if len(partes) < 2:
        return False
    if not all(_LABEL.match(p) for p in partes):
        return False
    return bool(_TLD.match(partes[-1]))


def validar_url(texto: str) -> str:
    """
    Devolve o URL normalizado ou lança URLInvalido.
    Se o utilizador colar só o domínio (ex.: www.exemplo.pt), acrescenta https://.
    """
    if texto is None or not texto.strip():
        raise URLInvalido("Introduza um URL para iniciar a análise.")

    url = texto.strip()
    if len(url) > TAMANHO_MAXIMO:
        raise URLInvalido("O URL é demasiado longo (máximo 2048 caracteres).")
    if any(c.isspace() for c in url):
        raise URLInvalido("O texto introduzido não é um URL válido: contém espaços.")

    if "://" not in url:
        url = "https://" + url

    try:
        partes = urlsplit(url)
        host = partes.hostname  # já vem em minúsculas
        partes.port  # lança ValueError se a porta for inválida
    except ValueError:
        raise URLInvalido("O texto introduzido não é um URL válido.")

    if partes.scheme.lower() not in ("http", "https"):
        raise URLInvalido("Só são aceites endereços que comecem por http:// ou https://.")
    if not host or not _host_valido(host):
        raise URLInvalido("O texto introduzido não é um URL válido. Exemplo: https://www.exemplo.pt")

    return url
