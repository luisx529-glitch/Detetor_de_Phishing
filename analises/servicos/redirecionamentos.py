"""RF7 — verificação de redirecionamentos.

Segue a cadeia de redirecionamentos com pedidos HEAD (sem descarregar nem executar
a página). Por segurança, nunca faz pedidos a endereços internos (127.0.0.1,
192.168.x.x, etc.), para que a plataforma não possa ser usada para atacar a rede
onde está instalada (SSRF).
"""

import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import requests
from django.conf import settings

from .deteccao import Detecao
from .estrutura import dominio_registado

CODIGOS_REDIRECIONAMENTO = {301, 302, 303, 307, 308}
CABECALHOS = {"User-Agent": "DetetorPhishing/1.0 (projeto academico ESTGL)"}


@dataclass
class Salto:
    ordem: int
    url_origem: str
    url_destino: str
    codigo_http: int
    mudou_dominio: bool


@dataclass
class ResultadoRedirecionamentos:
    url_final: str | None
    saltos: list[Salto] = field(default_factory=list)
    detecoes: list[Detecao] = field(default_factory=list)
    aviso: str | None = None  # ex.: "Não foi possível contactar o site"


def _endereco_interno(host: str) -> bool:
    """True se o host for (ou resolver para) um endereço privado/local."""
    try:
        enderecos = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        return False  # não resolve: o pedido vai falhar normalmente
    for e in enderecos:
        ip = ipaddress.ip_address(e.split("%")[0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True
    return False


def _dominio(url: str) -> str:
    host = urlsplit(url).hostname or ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return dominio_registado(host)


def _pedido(url: str) -> requests.Response:
    timeout = settings.ANALISE_TIMEOUT
    r = requests.head(url, allow_redirects=False, timeout=timeout, headers=CABECALHOS)
    if r.status_code in (403, 405, 501):  # alguns servidores não aceitam HEAD
        r = requests.get(url, allow_redirects=False, timeout=timeout, headers=CABECALHOS, stream=True)
        r.close()
    return r


def verificar_redirecionamentos(url: str) -> ResultadoRedirecionamentos:
    resultado = ResultadoRedirecionamentos(url_final=None)
    atual = url
    maximo = settings.ANALISE_MAX_REDIRECIONAMENTOS

    for ordem in range(1, maximo + 2):
        host = urlsplit(atual).hostname or ""
        if _endereco_interno(host):
            resultado.aviso = "O endereço aponta para uma rede interna; por segurança não foi contactado."
            break
        try:
            resposta = _pedido(atual)
        except requests.RequestException:
            resultado.aviso = "Não foi possível contactar o site (pode estar offline ou bloqueado)."
            break

        destino = resposta.headers.get("Location")
        if resposta.status_code not in CODIGOS_REDIRECIONAMENTO or not destino:
            resultado.url_final = atual
            break
        if ordem > maximo:
            resultado.aviso = f"Mais de {maximo} redirecionamentos: a verificação parou."
            break

        destino = urljoin(atual, destino)
        resultado.saltos.append(
            Salto(
                ordem=ordem,
                url_origem=atual,
                url_destino=destino,
                codigo_http=resposta.status_code,
                mudou_dominio=_dominio(atual) != _dominio(destino),
            )
        )
        atual = destino

    if resultado.url_final is None and resultado.saltos:
        resultado.url_final = resultado.saltos[-1].url_destino

    outros = sorted({_dominio(s.url_destino) for s in resultado.saltos if s.mudou_dominio})
    if outros:
        resultado.detecoes.append(
            Detecao(
                "REDIRECIONA_OUTRO_DOMINIO",
                ", ".join(outros)[:255],
                f"O link leva a outro endereço ({', '.join(outros)}) diferente do que aparece na mensagem.",
            )
        )
    if len(resultado.saltos) >= 3:
        resultado.detecoes.append(
            Detecao(
                "MUITOS_REDIRECIONAMENTOS",
                str(len(resultado.saltos)),
                f"O link passa por {len(resultado.saltos)} redirecionamentos até chegar ao destino, "
                "uma técnica usada para escapar a filtros de segurança.",
            )
        )
    return resultado
