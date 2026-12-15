from dataclasses import dataclass


@dataclass
class Detecao:
    """Um indicador encontrado durante a análise, antes de ser pontuado."""

    codigo: str          # tem de existir na tabela Indicador
    valor: str           # o que foi encontrado (ex.: "paypa1")
    explicacao: str      # texto simples mostrado ao utilizador (RF10)
