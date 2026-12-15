"""API REST (Django REST Framework).

POST /api/analises/          analisa um URL               (RF1–RF10)
GET  /api/analises/          histórico do utilizador      (RF11)  ?nivel=ALTO&q=texto
GET  /api/analises/<id>/     detalhe de uma análise       (RF11)
GET  /api/estatisticas/      números do dashboard         (RF12)
"""
from django.db.models import Count, Q
from rest_framework import generics, permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Analise, NivelRisco, ResultadoIndicador
from .serializers import (AnaliseDetalheSerializer, AnaliseResumoSerializer,
                          PedidoAnaliseSerializer)
from .servicos.analisador import executar_analise
from .servicos.validador import URLInvalido

CHAVE_SESSAO = "analises_anonimas"


def _consultas_detalhe():
    return Analise.objects.prefetch_related(
        "resultados__indicador", "redirecionamentos", "consultas__fonte"
    )


class AnaliseListaCriar(generics.ListCreateAPIView):
    serializer_class = AnaliseResumoSerializer

    def get_permissions(self):
        # Analisar é livre (RF13: funciona sem conta); o histórico exige sessão.
        if self.request.method == "POST":
            return [permissions.AllowAny()]
        return [permissions.IsAuthenticated()]

    def get_queryset(self):
        qs = Analise.objects.filter(utilizador=self.request.user)
        nivel = self.request.query_params.get("nivel", "").upper()
        if nivel in NivelRisco.values:
            qs = qs.filter(nivel_risco=nivel)
        termo = self.request.query_params.get("q", "").strip()
        if termo:
            qs = qs.filter(Q(url_original__icontains=termo) | Q(dominio__icontains=termo))
        ordem = self.request.query_params.get("ordem")
        if ordem == "antigas":
            qs = qs.order_by("data_analise")
        elif ordem == "risco":
            qs = qs.order_by("-pontuacao", "-data_analise")
        return qs

    def create(self, request, *args, **kwargs):
        pedido = PedidoAnaliseSerializer(data=request.data)
        pedido.is_valid(raise_exception=True)
        try:
            analise = executar_analise(pedido.validated_data["url"], request.user)
        except URLInvalido as erro:
            return Response({"erro": str(erro)}, status=status.HTTP_400_BAD_REQUEST)

        if not request.user.is_authenticated:
            # guarda na sessão para o visitante poder voltar a ver o resultado
            ids = request.session.get(CHAVE_SESSAO, [])
            request.session[CHAVE_SESSAO] = (ids + [analise.id])[-50:]

        recarregada = _consultas_detalhe().get(pk=analise.pk)
        recarregada.aviso_redirecionamentos = analise.aviso_redirecionamentos
        return Response(AnaliseDetalheSerializer(recarregada).data, status=status.HTTP_201_CREATED)


class AnaliseDetalhe(generics.RetrieveAPIView):
    serializer_class = AnaliseDetalheSerializer
    permission_classes = [permissions.AllowAny]

    def get_queryset(self):
        """Cada utilizador só vê as suas análises; um visitante só vê as da sua sessão."""
        qs = _consultas_detalhe()
        if self.request.user.is_authenticated:
            return qs.filter(utilizador=self.request.user)
        return qs.filter(utilizador__isnull=True, id__in=self.request.session.get(CHAVE_SESSAO, []))


class Estatisticas(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        analises = Analise.objects.filter(utilizador=request.user)
        por_nivel = {n: 0 for n in NivelRisco.values}
        for linha in analises.values("nivel_risco").annotate(total=Count("id")):
            por_nivel[linha["nivel_risco"]] = linha["total"]

        indicadores = (
            ResultadoIndicador.objects.filter(analise__utilizador=request.user)
            .values("indicador__codigo", "indicador__nome")
            .annotate(total=Count("id"))
            .order_by("-total")[:6]
        )
        dominios = (
            analises.values("dominio").annotate(total=Count("id")).order_by("-total")[:5]
        )
        ultimas = AnaliseResumoSerializer(analises[:5], many=True).data

        return Response({
            "total": analises.count(),
            "por_nivel": por_nivel,
            "indicadores_mais_detetados": [
                {"codigo": i["indicador__codigo"], "nome": i["indicador__nome"], "total": i["total"]}
                for i in indicadores
            ],
            "dominios_mais_analisados": list(dominios),
            "ultimas_analises": ultimas,
        })
