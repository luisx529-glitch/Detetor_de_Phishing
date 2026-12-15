"""RF3, RF4, RF5 e RF6 — análise da estrutura, HTTPS, domínio/IP e padrões suspeitos."""

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from .deteccao import Detecao

# Sufixos de 2 níveis mais comuns (para separar "exemplo.com.pt" corretamente).
SUFIXOS_DUPLOS = {
    "com.pt",
    "org.pt",
    "gov.pt",
    "edu.pt",
    "net.pt",
    "int.pt",
    "publ.pt",
    "nome.pt",
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "com.br",
    "net.br",
    "org.br",
    "gov.br",
    "com.es",
    "org.es",
    "co.ao",
    "com.ao",
    "co.mz",
    "com.mz",
    "com.au",
    "co.jp",
}

# TLDs baratos/gratuitos muito usados em campanhas de phishing.
TLDS_SUSPEITOS = {
    "xyz",
    "top",
    "online",
    "site",
    "click",
    "help",
    "buzz",
    "live",
    "icu",
    "monster",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "zip",
    "mov",
    "rest",
    "cfd",
    "sbs",
    "quest",
    "support",
}

ENCURTADORES = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "ow.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "t.ly",
    "s.id",
    "buff.ly",
    "tiny.cc",
}

PALAVRAS_SUSPEITAS = [
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "confirm",
    "banking",
    "password",
    "wallet",
    "unlock",
    "suspend",
    "conta",
    "verificar",
    "confirmar",
    "atualizar",
    "pagamento",
    "seguranca",
    "premio",
    "senha",
    "bloqueado",
    "encomenda",
    "reembolso",
]

# Marca -> domínios oficiais (registados). Um URL que use o nome da marca
# fora destes domínios é suspeito.
MARCAS = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {
        "google.com",
        "google.pt",
        "goo.gl",
        "youtube.com",
        "googleusercontent.com",
        "googleapis.com",
        "gstatic.com",
    },
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "sharepoint.com"},
    "outlook": {"outlook.com", "live.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "netflix": {"netflix.com"},
    "amazon": {"amazon.com", "amazon.es", "amazon.co.uk", "amazonaws.com"},
    "facebook": {"facebook.com", "fb.com", "fbcdn.net"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "linkedin": {"linkedin.com"},
    "mbway": {"mbway.pt", "sibs.com"},
    "cgd": {"cgd.pt"},
    "millennium": {"millenniumbcp.pt"},
    "novobanco": {"novobanco.pt"},
    "santander": {"santander.pt", "santander.com"},
    "ctt": {"ctt.pt"},
    "financas": {"portaldasfinancas.gov.pt", "gov.pt"},
    "segsocial": {"seg-social.pt"},
}

# Trocas típicas para imitar letras (paypa1 -> paypal, g00gle -> google)
_TROCAS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


@dataclass
class ResultadoEstrutura:
    protocolo: str
    dominio: str
    subdominio: str | None
    caminho: str | None
    usa_https: bool
    usa_ip: bool
    detecoes: list[Detecao] = field(default_factory=list)


def dominio_registado(host: str) -> str:
    """'login.paypal.com' -> 'paypal.com'; 'www.cgd.com.pt' -> 'cgd.com.pt'."""
    partes = host.rstrip(".").split(".")
    if len(partes) >= 3 and ".".join(partes[-2:]) in SUFIXOS_DUPLOS:
        return ".".join(partes[-3:])
    return ".".join(partes[-2:])


def _levenshtein(a: str, b: str) -> int:
    anterior = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        atual = [i]
        for j, cb in enumerate(b, 1):
            atual.append(min(anterior[j] + 1, atual[j - 1] + 1, anterior[j - 1] + (ca != cb)))
        anterior = atual
    return anterior[-1]


def _procurar_marca(host: str, registado: str):
    """Devolve (palavra_encontrada, marca) se o host imitar uma marca conhecida."""
    if any(registado in oficiais for oficiais in MARCAS.values()):
        return None  # é um domínio oficial de uma marca conhecida
    palavras = [p for p in re.split(r"[.\-]", host) if p]
    for palavra in palavras:
        normal = palavra.lower().translate(_TROCAS)
        for marca in MARCAS:
            igual = normal == marca
            contem = len(marca) >= 5 and marca in normal
            parecido = len(marca) >= 5 and abs(len(normal) - len(marca)) <= 1 and _levenshtein(normal, marca) == 1
            if igual or contem or parecido:
                return palavra, marca
    return None


def analisar_estrutura(url: str) -> ResultadoEstrutura:
    partes = urlsplit(url)
    host = partes.hostname or ""
    protocolo = partes.scheme.lower()
    usa_https = protocolo == "https"

    try:
        ipaddress.ip_address(host)
        usa_ip = True
    except ValueError:
        usa_ip = False

    if usa_ip:
        registado, subdominio = host, None
    else:
        registado = dominio_registado(host)
        resto = host[: -len(registado)].rstrip(".")
        subdominio = resto or None

    caminho = partes.path if partes.path not in ("", "/") else None
    r = ResultadoEstrutura(protocolo, registado, subdominio, caminho, usa_https, usa_ip)
    d = r.detecoes

    # RF4 — HTTPS
    if not usa_https:
        d.append(
            Detecao(
                "SEM_HTTPS", "http://", "A ligação não é cifrada. Nunca introduza palavras-passe num site sem HTTPS."
            )
        )

    # RF5 — IP em vez de domínio
    if usa_ip:
        d.append(
            Detecao(
                "USA_IP",
                host,
                f"O endereço usa o IP {host} em vez de um nome de domínio. Sites legítimos quase nunca fazem isto.",
            )
        )

    if not usa_ip:
        # RF5 — subdomínios
        niveis = [p for p in (subdominio or "").split(".") if p and p != "www"]
        if len(niveis) >= 3:
            d.append(
                Detecao(
                    "MUITOS_SUBDOMINIOS",
                    subdominio,
                    f"O endereço tem {len(niveis)} níveis antes do domínio principal "
                    f"({registado}). Isto é usado para esconder o domínio verdadeiro.",
                )
            )

        # RF6 — imitação de marca
        marca = _procurar_marca(host, registado)
        if marca:
            palavra, nome = marca
            d.append(
                Detecao(
                    "IMITA_MARCA",
                    palavra,
                    f"“{palavra}” lembra a marca “{nome}”, mas o site não pertence ao domínio "
                    f"oficial dessa marca. O domínio verdadeiro é {registado}.",
                )
            )

        tld = registado.rsplit(".", 1)[-1]
        if tld in TLDS_SUSPEITOS:
            d.append(
                Detecao(
                    "TLD_SUSPEITO", "." + tld, f"A extensão “.{tld}” é barata e muito usada em campanhas de phishing."
                )
            )

        if registado in ENCURTADORES:
            d.append(
                Detecao("ENCURTADOR", registado, f"{registado} é um encurtador de links: esconde o destino verdadeiro.")
            )

        if "xn--" in host:
            d.append(
                Detecao(
                    "PUNYCODE",
                    host,
                    "O domínio usa caracteres especiais (punycode) que podem imitar letras "
                    "normais, por exemplo um “а” cirílico no lugar de um “a”.",
                )
            )

        if registado.split(".")[0].count("-") >= 3:
            d.append(
                Detecao(
                    "HIFENS_EXCESSIVOS",
                    registado,
                    "O domínio tem muitos hífens, comum em domínios criados à pressa para enganar.",
                )
            )

    # RF3 / RF6 — estrutura do endereço
    if "@" in (partes.netloc or ""):
        d.append(
            Detecao(
                "ARROBA_NO_URL",
                "@",
                "O endereço contém “@”. Tudo o que está antes do “@” é ignorado pelo browser, "
                "o que permite disfarçar o site real.",
            )
        )

    if partes.port and partes.port not in (80, 443):
        d.append(
            Detecao(
                "PORTA_INVULGAR",
                str(partes.port),
                f"O endereço usa a porta {partes.port}, pouco habitual em sites públicos.",
            )
        )

    if len(url) > 75:
        d.append(
            Detecao(
                "URL_LONGO",
                f"{len(url)} caracteres",
                f"O endereço é muito longo ({len(url)} caracteres), o que dificulta perceber para onde leva.",
            )
        )

    texto = unquote(f"{host}{partes.path}?{partes.query}").lower()
    encontradas = [p for p in PALAVRAS_SUSPEITAS if p in texto]
    if encontradas:
        lista = ", ".join(f"“{p}”" for p in encontradas[:4])
        d.append(
            Detecao(
                "PALAVRAS_SUSPEITAS",
                ", ".join(encontradas[:4]),
                f"Contém {lista}, palavras usadas para criar urgência ou pedir dados.",
            )
        )

    return r
