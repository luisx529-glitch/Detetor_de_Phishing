"""RF9 e RF10 — cálculo da pontuação, do nível de risco e dos motivos.

Regra:
  * cada indicador detetado soma o seu peso (tabela Indicador, editável no admin);
  * a pontuação final é limitada a 100;
  * Baixo 0–29, Médio 30–59, Alto 60–100;
  * se uma fonte de reputação confirmar o URL como malicioso, o nível é sempre Alto.
"""

from dataclasses import dataclass

from .deteccao import Detecao

LIMITE_MEDIO = 30
LIMITE_ALTO = 60
CODIGO_REPUTACAO = "REPUTACAO_MALICIOSA"


@dataclass
class Motivo:
    indicador: object  # instância de analises.models.Indicador
    detecao: Detecao
    pontos: int


@dataclass
class Classificacao:
    pontuacao: int
    nivel: str
    motivos: list[Motivo]


def nivel_para_pontuacao(pontuacao: int) -> str:
    if pontuacao >= LIMITE_ALTO:
        return "ALTO"
    if pontuacao >= LIMITE_MEDIO:
        return "MEDIO"
    return "BAIXO"


def classificar(detecoes: list[Detecao], indicadores: dict) -> Classificacao:
    """`indicadores` é um dicionário codigo -> Indicador (só os ativos)."""
    motivos, vistos = [], set()
    for d in detecoes:
        ind = indicadores.get(d.codigo)
        if ind is None or d.codigo in vistos:
            continue  # regra desativada ou repetida
        vistos.add(d.codigo)
        motivos.append(Motivo(ind, d, ind.peso))

    motivos.sort(key=lambda m: m.pontos, reverse=True)
    pontuacao = min(100, sum(m.pontos for m in motivos))
    nivel = nivel_para_pontuacao(pontuacao)
    if CODIGO_REPUTACAO in vistos:
        nivel = "ALTO"
        pontuacao = max(pontuacao, LIMITE_ALTO)
    return Classificacao(pontuacao, nivel, motivos)
