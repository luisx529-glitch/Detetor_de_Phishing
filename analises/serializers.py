from rest_framework import serializers

from .models import Analise, ConsultaReputacao, Redirecionamento, ResultadoIndicador


class PedidoAnaliseSerializer(serializers.Serializer):
    """Corpo do POST /api/analises/  ->  {"url": "..."}"""

    url = serializers.CharField(allow_blank=True, trim_whitespace=True, max_length=4096)


class ResultadoIndicadorSerializer(serializers.ModelSerializer):
    codigo = serializers.CharField(source="indicador.codigo")
    nome = serializers.CharField(source="indicador.nome")
    categoria = serializers.CharField(source="indicador.categoria")

    class Meta:
        model = ResultadoIndicador
        fields = ["codigo", "nome", "categoria", "valor_detetado", "pontos", "explicacao"]


class RedirecionamentoSerializer(serializers.ModelSerializer):
    class Meta:
        model = Redirecionamento
        fields = ["ordem", "url_origem", "url_destino", "codigo_http", "mudou_dominio"]


class ConsultaReputacaoSerializer(serializers.ModelSerializer):
    fonte = serializers.CharField(source="fonte.nome")
    estado_texto = serializers.CharField(source="get_estado_display")

    class Meta:
        model = ConsultaReputacao
        fields = ["fonte", "estado", "estado_texto", "detalhe", "data_consulta"]


class AnaliseResumoSerializer(serializers.ModelSerializer):
    """Usado na listagem do histórico (RF11)."""

    nivel_texto = serializers.CharField(source="get_nivel_risco_display")

    class Meta:
        model = Analise
        fields = ["id", "url_original", "dominio", "pontuacao", "nivel_risco", "nivel_texto", "data_analise"]


class AnaliseDetalheSerializer(serializers.ModelSerializer):
    """Resultado completo de uma análise (RF3–RF10)."""

    nivel_texto = serializers.CharField(source="get_nivel_risco_display")
    motivos = ResultadoIndicadorSerializer(source="resultados", many=True)
    redirecionamentos = RedirecionamentoSerializer(many=True)
    reputacao = ConsultaReputacaoSerializer(source="consultas", many=True)
    aviso_redirecionamentos = serializers.SerializerMethodField()

    class Meta:
        model = Analise
        fields = [
            "id",
            "url_original",
            "url_final",
            "protocolo",
            "dominio",
            "subdominio",
            "caminho",
            "usa_https",
            "usa_ip",
            "pontuacao",
            "nivel_risco",
            "nivel_texto",
            "data_analise",
            "motivos",
            "redirecionamentos",
            "reputacao",
            "aviso_redirecionamentos",
        ]

    def get_aviso_redirecionamentos(self, obj):
        return getattr(obj, "aviso_redirecionamentos", None)
