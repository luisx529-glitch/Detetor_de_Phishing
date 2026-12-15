"""Carrega o catálogo de indicadores (regras + pesos) e as fontes de reputação."""
from django.db import migrations

INDICADORES = [
    # codigo, nome, categoria, peso, descricao
    ("SEM_HTTPS", "Não utiliza HTTPS", "HTTPS", 15,
     "A ligação não é cifrada; os dados enviados podem ser intercetados."),
    ("USA_IP", "Usa um endereço IP em vez de domínio", "DOMINIO", 25,
     "Sites legítimos quase nunca usam o IP diretamente no endereço."),
    ("MUITOS_SUBDOMINIOS", "Muitos subdomínios", "DOMINIO", 10,
     "Vários níveis antes do domínio principal servem para o esconder."),
    ("IMITA_MARCA", "Domínio imita uma marca conhecida", "DOMINIO", 30,
     "Usa o nome (ou um nome parecido) de uma marca fora do domínio oficial."),
    ("TLD_SUSPEITO", "Extensão de domínio pouco comum", "DOMINIO", 8,
     "Extensões baratas muito usadas em campanhas de phishing."),
    ("PUNYCODE", "Caracteres que imitam letras", "DOMINIO", 15,
     "Domínio em punycode, que pode imitar letras normais."),
    ("HIFENS_EXCESSIVOS", "Muitos hífens no domínio", "DOMINIO", 5,
     "Domínios com muitos hífens são comuns em sites falsos."),
    ("ENCURTADOR", "Encurtador de URL", "ESTRUTURA", 10,
     "O destino verdadeiro do link está escondido."),
    ("ARROBA_NO_URL", "Contém “@” no endereço", "ESTRUTURA", 15,
     "Tudo antes do “@” é ignorado e pode disfarçar o site real."),
    ("PORTA_INVULGAR", "Porta invulgar", "ESTRUTURA", 8,
     "Sites públicos usam normalmente as portas 80 ou 443."),
    ("URL_LONGO", "Endereço muito longo", "ESTRUTURA", 5,
     "Endereços longos dificultam perceber para onde levam."),
    ("PALAVRAS_SUSPEITAS", "Palavras suspeitas no endereço", "ESTRUTURA", 10,
     "Palavras como login, verificar ou pagamento criam urgência."),
    ("REDIRECIONA_OUTRO_DOMINIO", "Redireciona para outro domínio", "REDIRECIONAMENTO", 15,
     "O link leva a um site diferente do que aparece na mensagem."),
    ("MUITOS_REDIRECIONAMENTOS", "Muitos redirecionamentos", "REDIRECIONAMENTO", 10,
     "Cadeias longas de redirecionamentos servem para escapar a filtros."),
    ("REPUTACAO_MALICIOSA", "Registado como perigoso", "REPUTACAO", 60,
     "Uma fonte de reputação externa tem o URL registado como perigoso."),
]

FONTES = [
    ("Google Safe Browsing", "https://safebrowsing.googleapis.com/v4/threatMatches:find"),
    ("VirusTotal", "https://www.virustotal.com/api/v3/urls/"),
    ("URLhaus", "https://urlhaus-api.abuse.ch/v1/url/"),
]


def carregar(apps, schema_editor):
    Indicador = apps.get_model("analises", "Indicador")
    FonteReputacao = apps.get_model("analises", "FonteReputacao")
    for codigo, nome, categoria, peso, descricao in INDICADORES:
        Indicador.objects.update_or_create(
            codigo=codigo,
            defaults={"nome": nome, "categoria": categoria, "peso": peso, "descricao": descricao},
        )
    for nome, url in FONTES:
        FonteReputacao.objects.update_or_create(nome=nome, defaults={"url_api": url})


def remover(apps, schema_editor):
    apps.get_model("analises", "Indicador").objects.all().delete()
    apps.get_model("analises", "FonteReputacao").objects.all().delete()


class Migration(migrations.Migration):
    dependencies = [("analises", "0001_initial")]
    operations = [migrations.RunPython(carregar, remover)]
