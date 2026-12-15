"""RF8 — consulta da reputação do URL em APIs externas.

Cada fonte devolve um estado:
  MALICIOSO  -> a fonte tem o URL registado como perigoso
  LIMPO      -> a fonte não tem o URL registado
  SEM_INFO   -> não há informação (fonte sem chave configurada ou URL desconhecido)
  ERRO       -> a consulta falhou (rede, limite de pedidos, ...)
Nunca se apresenta como confirmada uma informação que não existe.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import requests
from django.conf import settings

GSB = "Google Safe Browsing"
VT = "VirusTotal"
URLHAUS = "URLhaus"

URLS_API = {
    GSB: "https://safebrowsing.googleapis.com/v4/threatMatches:find",
    VT: "https://www.virustotal.com/api/v3/urls/",
    URLHAUS: "https://urlhaus-api.abuse.ch/v1/url/",
}


@dataclass
class RespostaReputacao:
    fonte: str
    estado: str
    detalhe: str


def _google_safe_browsing(url: str) -> RespostaReputacao:
    chave = settings.GOOGLE_SAFE_BROWSING_KEY
    if not chave:
        return RespostaReputacao(GSB, "SEM_INFO", "Chave de API não configurada.")
    corpo = {
        "client": {"clientId": "detetor-phishing-estgl", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                            "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    r = requests.post(URLS_API[GSB], params={"key": chave}, json=corpo, timeout=settings.ANALISE_TIMEOUT)
    r.raise_for_status()
    ameacas = sorted({m["threatType"] for m in r.json().get("matches", [])})
    if ameacas:
        return RespostaReputacao(GSB, "MALICIOSO", "Listado como: " + ", ".join(ameacas))
    return RespostaReputacao(GSB, "LIMPO", "Não consta da lista de sites perigosos.")


def _virustotal(url: str) -> RespostaReputacao:
    chave = settings.VIRUSTOTAL_KEY
    if not chave:
        return RespostaReputacao(VT, "SEM_INFO", "Chave de API não configurada.")
    identificador = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    r = requests.get(URLS_API[VT] + identificador, headers={"x-apikey": chave},
                     timeout=settings.ANALISE_TIMEOUT)
    if r.status_code == 404:
        return RespostaReputacao(VT, "SEM_INFO", "Este URL nunca foi analisado pelo VirusTotal.")
    r.raise_for_status()
    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    maus = stats.get("malicious", 0) + stats.get("suspicious", 0)
    total = sum(stats.values())
    if maus > 0:
        return RespostaReputacao(VT, "MALICIOSO", f"{maus} de {total} motores sinalizaram o URL.")
    return RespostaReputacao(VT, "LIMPO", f"Nenhum dos {total} motores sinalizou o URL.")


def _urlhaus(url: str) -> RespostaReputacao:
    chave = settings.URLHAUS_KEY
    if not chave:
        return RespostaReputacao(URLHAUS, "SEM_INFO", "Chave de API não configurada.")
    r = requests.post(URLS_API[URLHAUS], data={"url": url}, headers={"Auth-Key": chave},
                      timeout=settings.ANALISE_TIMEOUT)
    r.raise_for_status()
    dados = r.json()
    if dados.get("query_status") == "ok":
        ameaca = dados.get("threat") or "malware"
        return RespostaReputacao(URLHAUS, "MALICIOSO", f"Listado no URLhaus ({ameaca}).")
    if dados.get("query_status") == "no_results":
        return RespostaReputacao(URLHAUS, "LIMPO", "Não listado no URLhaus.")
    return RespostaReputacao(URLHAUS, "SEM_INFO", f"Resposta: {dados.get('query_status')}")


FONTES = {GSB: _google_safe_browsing, VT: _virustotal, URLHAUS: _urlhaus}


def _consultar(nome: str, url: str) -> RespostaReputacao:
    try:
        return FONTES[nome](url)
    except (requests.RequestException, KeyError, ValueError) as erro:
        return RespostaReputacao(nome, "ERRO", f"Não foi possível consultar a fonte ({type(erro).__name__}).")


def consultar_reputacao(url: str, fontes_ativas: list[str]) -> list[RespostaReputacao]:
    """Consulta as fontes ativas em paralelo, para a análise não demorar mais do que o necessário."""
    nomes = [n for n in fontes_ativas if n in FONTES]
    if not nomes:
        return []
    with ThreadPoolExecutor(max_workers=len(nomes)) as ex:
        return list(ex.map(lambda n: _consultar(n, url), nomes))
