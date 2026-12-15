"""Views que devolvem as páginas HTML. Os dados são pedidos à API pelo JavaScript."""

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView
from django.shortcuts import redirect, render

from .forms import LoginForm, RegistoForm


def home(request):
    return render(request, "analises/home.html")


def resultado(request, pk):
    return render(request, "analises/resultado.html", {"analise_id": pk})


@login_required
def historico(request):
    return render(request, "analises/historico.html")


@login_required
def dashboard(request):
    return render(request, "analises/dashboard.html")


def registo(request):
    if request.user.is_authenticated:
        return redirect("home")
    form = RegistoForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        utilizador = form.save()
        login(request, utilizador)
        messages.success(request, "Conta criada. As suas análises passam a ficar guardadas.")
        return redirect("home")
    return render(request, "registration/registo.html", {"form": form})


class Entrar(LoginView):
    template_name = "registration/login.html"
    authentication_form = LoginForm
    redirect_authenticated_user = True
