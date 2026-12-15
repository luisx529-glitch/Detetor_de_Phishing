from django.contrib.auth.views import LogoutView
from django.urls import path

from . import api, views

urlpatterns = [
    # páginas
    path("", views.home, name="home"),
    path("analises/<int:pk>/", views.resultado, name="resultado"),
    path("historico/", views.historico, name="historico"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path("entrar/", views.Entrar.as_view(), name="login"),
    path("sair/", LogoutView.as_view(), name="logout"),
    path("registo/", views.registo, name="registo"),
    # API REST
    path("api/analises/", api.AnaliseListaCriar.as_view(), name="api-analises"),
    path("api/analises/<int:pk>/", api.AnaliseDetalhe.as_view(), name="api-analise-detalhe"),
    path("api/estatisticas/", api.Estatisticas.as_view(), name="api-estatisticas"),
]
