"""python manage.py dados_demo  — cria um utilizador de demonstração com análises reais."""

from django.contrib.auth.models import User
from django.core.management.base import BaseCommand

from analises.servicos.analisador import executar_analise

URLS = [
    "https://www.cgd.pt/Particulares",
    "http://netflix-pagamento.help/conta",
    "https://moodle.ipv.pt/login",
    "https://mbway-premio.online/receber",
    "https://bit.ly/3xEmPlo",
    "http://192.168.4.20/ctt/encomenda",
    "https://www.ipv.pt/",
    "http://paypa1-seguranca.verify-account.xyz/login?id=8823",
]


class Command(BaseCommand):
    help = "Cria o utilizador 'demo' (palavra-passe Demo2026!) e faz análises de exemplo."

    def handle(self, *args, **opcoes):
        user, criado = User.objects.get_or_create(username="demo", defaults={"email": "demo@exemplo.pt"})
        if criado:
            user.set_password("Demo2026!")
            user.save()
        for url in URLS:
            a = executar_analise(url, user)
            self.stdout.write(f"{a.nivel_risco:6} {a.pontuacao:3}  {url}")
        self.stdout.write(self.style.SUCCESS("Pronto. Entre com demo / Demo2026!"))
