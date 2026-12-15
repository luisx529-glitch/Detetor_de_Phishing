from django.conf import settings
from django.db import models


class NivelRisco(models.TextChoices):
    BAIXO = "BAIXO", "Baixo"
    MEDIO = "MEDIO", "Médio"
    ALTO = "ALTO", "Alto"


class Analise(models.Model):
    """Uma análise de um URL (RF1–RF10)."""

    utilizador = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="analises",
    )
    url_original = models.CharField(max_length=2048)
    url_final = models.CharField(max_length=2048, null=True, blank=True)
    protocolo = models.CharField(max_length=10)
    dominio = models.CharField(max_length=255)
    subdominio = models.CharField(max_length=255, null=True, blank=True)
    caminho = models.CharField(max_length=2048, null=True, blank=True)
    usa_https = models.BooleanField(default=False)
    usa_ip = models.BooleanField(default=False)
    pontuacao = models.PositiveSmallIntegerField(default=0)  # 0–100
    nivel_risco = models.CharField(max_length=10, choices=NivelRisco.choices)
    data_analise = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-data_analise"]
        verbose_name = "análise"
        verbose_name_plural = "análises"

    def __str__(self):
        return f"{self.url_original} ({self.nivel_risco})"


class Indicador(models.Model):
    """Catálogo das regras de deteção. O peso pode ser alterado no admin."""

    class Categoria(models.TextChoices):
        ESTRUTURA = "ESTRUTURA", "Estrutura"
        HTTPS = "HTTPS", "HTTPS"
        DOMINIO = "DOMINIO", "Domínio"
        REDIRECIONAMENTO = "REDIRECIONAMENTO", "Redirecionamento"
        REPUTACAO = "REPUTACAO", "Reputação"

    codigo = models.CharField(max_length=50, unique=True)
    nome = models.CharField(max_length=100)
    categoria = models.CharField(max_length=20, choices=Categoria.choices)
    descricao = models.TextField()
    peso = models.PositiveSmallIntegerField()
    ativo = models.BooleanField(default=True)

    class Meta:
        verbose_name_plural = "indicadores"

    def __str__(self):
        return f"{self.codigo} (+{self.peso})"


class ResultadoIndicador(models.Model):
    """Um indicador detetado numa análise (RF6, RF10)."""

    analise = models.ForeignKey(Analise, on_delete=models.CASCADE, related_name="resultados")
    indicador = models.ForeignKey(Indicador, on_delete=models.PROTECT, related_name="resultados")
    valor_detetado = models.CharField(max_length=255, blank=True)
    pontos = models.PositiveSmallIntegerField()
    explicacao = models.TextField()

    class Meta:
        ordering = ["-pontos"]
        constraints = [
            models.UniqueConstraint(fields=["analise", "indicador"], name="indicador_unico_por_analise")
        ]


class Redirecionamento(models.Model):
    """Um salto da cadeia de redirecionamentos (RF7)."""

    analise = models.ForeignKey(Analise, on_delete=models.CASCADE, related_name="redirecionamentos")
    ordem = models.PositiveSmallIntegerField()
    url_origem = models.CharField(max_length=2048)
    url_destino = models.CharField(max_length=2048)
    codigo_http = models.PositiveSmallIntegerField()
    mudou_dominio = models.BooleanField(default=False)

    class Meta:
        ordering = ["ordem"]


class FonteReputacao(models.Model):
    """Catálogo das APIs externas de reputação."""

    nome = models.CharField(max_length=50, unique=True)
    url_api = models.CharField(max_length=255)
    ativa = models.BooleanField(default=True)

    class Meta:
        verbose_name = "fonte de reputação"
        verbose_name_plural = "fontes de reputação"

    def __str__(self):
        return self.nome


class ConsultaReputacao(models.Model):
    """Resposta de uma fonte de reputação para uma análise (RF8)."""

    class Estado(models.TextChoices):
        MALICIOSO = "MALICIOSO", "Malicioso"
        LIMPO = "LIMPO", "Não listado"
        SEM_INFO = "SEM_INFO", "Sem informação"
        ERRO = "ERRO", "Erro na consulta"

    analise = models.ForeignKey(Analise, on_delete=models.CASCADE, related_name="consultas")
    fonte = models.ForeignKey(FonteReputacao, on_delete=models.PROTECT, related_name="consultas")
    estado = models.CharField(max_length=15, choices=Estado.choices)
    detalhe = models.TextField(null=True, blank=True)
    data_consulta = models.DateTimeField(auto_now_add=True)
