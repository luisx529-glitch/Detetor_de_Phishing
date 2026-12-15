from django.contrib import admin

from .models import (Analise, ConsultaReputacao, FonteReputacao, Indicador,
                     Redirecionamento, ResultadoIndicador)


class ResultadoInline(admin.TabularInline):
    model = ResultadoIndicador
    extra = 0


class RedirecionamentoInline(admin.TabularInline):
    model = Redirecionamento
    extra = 0


class ConsultaInline(admin.TabularInline):
    model = ConsultaReputacao
    extra = 0


@admin.register(Analise)
class AnaliseAdmin(admin.ModelAdmin):
    list_display = ["url_original", "nivel_risco", "pontuacao", "utilizador", "data_analise"]
    list_filter = ["nivel_risco", "usa_https"]
    search_fields = ["url_original", "dominio"]
    inlines = [ResultadoInline, RedirecionamentoInline, ConsultaInline]


@admin.register(Indicador)
class IndicadorAdmin(admin.ModelAdmin):
    list_display = ["codigo", "nome", "categoria", "peso", "ativo"]
    list_editable = ["peso", "ativo"]
    list_filter = ["categoria"]


@admin.register(FonteReputacao)
class FonteAdmin(admin.ModelAdmin):
    list_display = ["nome", "url_api", "ativa"]
    list_editable = ["ativa"]
