"""Orquestra a análise completa de um URL e guarda o resultado na base de dados."""

from django.db import transaction

from ..models import Analise, ConsultaReputacao, FonteReputacao, Indicador, Redirecionamento, ResultadoIndicador
from .deteccao import Detecao
from .estrutura import analisar_estrutura
from .motor_risco import CODIGO_REPUTACAO, classificar
from .redirecionamentos import verificar_redirecionamentos
from .reputacao import consultar_reputacao
from .validador import validar_url


def executar_analise(texto_url: str, utilizador=None) -> Analise:
    """
    Executa RF2 → RF10 e devolve a Analise guardada.
    Lança validador.URLInvalido se o URL não tiver formato válido (nada é guardado).
    """
    url = validar_url(texto_url)  # RF2
    estrutura = analisar_estrutura(url)  # RF3–RF6
    redir = verificar_redirecionamentos(url)  # RF7

    fontes = {f.nome: f for f in FonteReputacao.objects.filter(ativa=True)}
    alvo = redir.url_final or url
    respostas = consultar_reputacao(alvo, list(fontes))  # RF8

    detecoes = estrutura.detecoes + redir.detecoes
    maliciosas = [r.fonte for r in respostas if r.estado == "MALICIOSO"]
    if maliciosas:
        detecoes.append(
            Detecao(
                CODIGO_REPUTACAO,
                ", ".join(maliciosas),
                f"O endereço está registado como perigoso em: {', '.join(maliciosas)}.",
            )
        )

    indicadores = {i.codigo: i for i in Indicador.objects.filter(ativo=True)}
    resultado = classificar(detecoes, indicadores)  # RF9–RF10

    with transaction.atomic():
        analise = Analise.objects.create(
            utilizador=utilizador if utilizador and utilizador.is_authenticated else None,
            url_original=url,
            url_final=redir.url_final,
            protocolo=estrutura.protocolo,
            dominio=estrutura.dominio,
            subdominio=estrutura.subdominio,
            caminho=estrutura.caminho,
            usa_https=estrutura.usa_https,
            usa_ip=estrutura.usa_ip,
            pontuacao=resultado.pontuacao,
            nivel_risco=resultado.nivel,
        )
        ResultadoIndicador.objects.bulk_create(
            [
                ResultadoIndicador(
                    analise=analise,
                    indicador=m.indicador,
                    valor_detetado=m.detecao.valor[:255],
                    pontos=m.pontos,
                    explicacao=m.detecao.explicacao,
                )
                for m in resultado.motivos
            ]
        )
        Redirecionamento.objects.bulk_create(
            [
                Redirecionamento(
                    analise=analise,
                    ordem=s.ordem,
                    url_origem=s.url_origem,
                    url_destino=s.url_destino,
                    codigo_http=s.codigo_http,
                    mudou_dominio=s.mudou_dominio,
                )
                for s in redir.saltos
            ]
        )
        ConsultaReputacao.objects.bulk_create(
            [
                ConsultaReputacao(analise=analise, fonte=fontes[r.fonte], estado=r.estado, detalhe=r.detalhe)
                for r in respostas
            ]
        )

    analise.aviso_redirecionamentos = redir.aviso  # só para a resposta, não é guardado
    return analise
