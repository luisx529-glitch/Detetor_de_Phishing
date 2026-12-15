"""Testes automáticos: correr com  python manage.py test
Os pedidos de rede (sites e APIs externas) são simulados, por isso os testes
funcionam sem Internet e sem chaves de API.
"""

from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from .models import Analise, Indicador
from .servicos.deteccao import Detecao
from .servicos.estrutura import analisar_estrutura, dominio_registado
from .servicos.motor_risco import classificar
from .servicos.redirecionamentos import verificar_redirecionamentos
from .servicos.reputacao import RespostaReputacao
from .servicos.validador import URLInvalido, validar_url


def codigos(url):
    return {d.codigo for d in analisar_estrutura(url).detecoes}


class ValidadorTestes(TestCase):
    """RF1 e RF2"""

    def test_campo_vazio_e_rejeitado(self):
        with self.assertRaisesMessage(URLInvalido, "Introduza um URL"):
            validar_url("   ")

    def test_texto_que_nao_e_url_e_rejeitado(self):
        for texto in ["banco seguro login", "olá", "http://", "ftp://exemplo.com", "https://exemplo"]:
            with self.subTest(texto=texto), self.assertRaises(URLInvalido):
                validar_url(texto)

    def test_url_valido_e_aceite(self):
        self.assertEqual(validar_url(" https://www.ipv.pt/ "), "https://www.ipv.pt/")
        self.assertEqual(validar_url("http://192.168.1.1/x"), "http://192.168.1.1/x")

    def test_dominio_sem_protocolo_recebe_https(self):
        self.assertEqual(validar_url("www.exemplo.pt"), "https://www.exemplo.pt")


class EstruturaTestes(TestCase):
    """RF3–RF6"""

    def test_dominio_registado(self):
        self.assertEqual(dominio_registado("login.paypal.com"), "paypal.com")
        self.assertEqual(dominio_registado("www.cgd.com.pt"), "cgd.com.pt")

    def test_url_de_phishing_tipico(self):
        r = analisar_estrutura("http://paypa1-seguranca.verify-account.xyz/login?id=8823")
        self.assertFalse(r.usa_https)
        self.assertEqual(r.dominio, "verify-account.xyz")
        self.assertEqual(r.subdominio, "paypa1-seguranca")
        c = {d.codigo for d in r.detecoes}
        self.assertTrue({"SEM_HTTPS", "IMITA_MARCA", "TLD_SUSPEITO", "PALAVRAS_SUSPEITAS"} <= c)

    def test_site_oficial_nao_e_imitacao(self):
        self.assertNotIn("IMITA_MARCA", codigos("https://www.paypal.com/pt/home"))
        self.assertEqual(codigos("https://www.ipv.pt/"), set())

    def test_ip_arroba_porta_e_encurtador(self):
        self.assertIn("USA_IP", codigos("http://192.168.4.20/ctt/encomenda"))
        self.assertIn("ARROBA_NO_URL", codigos("https://www.cgd.pt@mal.example.com/"))
        self.assertIn("PORTA_INVULGAR", codigos("https://exemplo.com:8443/"))
        self.assertIn("ENCURTADOR", codigos("https://bit.ly/abc"))

    def test_muitos_subdominios(self):
        self.assertIn("MUITOS_SUBDOMINIOS", codigos("https://a.b.c.exemplo.com/"))
        self.assertNotIn("MUITOS_SUBDOMINIOS", codigos("https://www.exemplo.com/"))


class MotorRiscoTestes(TestCase):
    """RF9 e RF10 (os indicadores vêm da migração 0002)."""

    def setUp(self):
        self.ind = {i.codigo: i for i in Indicador.objects.all()}

    def test_sem_detecoes_e_baixo(self):
        r = classificar([], self.ind)
        self.assertEqual((r.pontuacao, r.nivel), (0, "BAIXO"))

    def test_soma_dos_pesos_e_niveis(self):
        r = classificar(
            [Detecao("SEM_HTTPS", "", ""), Detecao("PALAVRAS_SUSPEITAS", "", ""), Detecao("TLD_SUSPEITO", "", "")],
            self.ind,
        )
        self.assertEqual(r.pontuacao, 15 + 10 + 8)
        self.assertEqual(r.nivel, "MEDIO")

    def test_pontuacao_limitada_a_100(self):
        tudo = [Detecao(c, "", "") for c in self.ind if c != "REPUTACAO_MALICIOSA"]
        self.assertEqual(classificar(tudo, self.ind).pontuacao, 100)

    def test_reputacao_maliciosa_obriga_a_alto(self):
        r = classificar([Detecao("REPUTACAO_MALICIOSA", "", "")], self.ind)
        self.assertEqual(r.nivel, "ALTO")

    def test_indicador_desativado_nao_conta(self):
        ind = dict(self.ind)
        ind.pop("SEM_HTTPS")
        self.assertEqual(classificar([Detecao("SEM_HTTPS", "", "")], ind).pontuacao, 0)


def resposta(codigo, location=None):
    r = MagicMock(status_code=codigo)
    r.headers = {"Location": location} if location else {}
    return r


class RedirecionamentosTestes(TestCase):
    """RF7"""

    @patch("analises.servicos.redirecionamentos._endereco_interno", return_value=False)
    @patch("analises.servicos.redirecionamentos._pedido")
    def test_redirecionamento_para_outro_dominio(self, pedido, _):
        pedido.side_effect = [resposta(302, "https://login-verify.top/acesso"), resposta(200)]
        r = verificar_redirecionamentos("http://bit.ly/abc")
        self.assertEqual(r.url_final, "https://login-verify.top/acesso")
        self.assertEqual(len(r.saltos), 1)
        self.assertTrue(r.saltos[0].mudou_dominio)
        self.assertIn("REDIRECIONA_OUTRO_DOMINIO", {d.codigo for d in r.detecoes})

    @patch("analises.servicos.redirecionamentos._pedido")
    def test_nao_contacta_rede_interna(self, pedido):
        r = verificar_redirecionamentos("http://127.0.0.1/admin")
        pedido.assert_not_called()
        self.assertIn("rede interna", r.aviso)


SEM_REDE = [
    patch("analises.servicos.redirecionamentos._endereco_interno", return_value=False),
    patch("analises.servicos.redirecionamentos._pedido", return_value=resposta(200)),
]


@override_settings(GOOGLE_SAFE_BROWSING_KEY="", VIRUSTOTAL_KEY="", URLHAUS_KEY="")
class APITestes(TestCase):
    """RF1–RF13 através da API REST."""

    def setUp(self):
        for p in SEM_REDE:
            p.start()
            self.addCleanup(p.stop)
        self.cliente = APIClient()
        self.ana = User.objects.create_user("ana", "ana@exemplo.pt", "palavra-passe-123")
        self.rui = User.objects.create_user("rui", "rui@exemplo.pt", "palavra-passe-123")

    def analisar(self, url, cliente=None):
        return (cliente or self.cliente).post("/api/analises/", {"url": url}, format="json")

    def test_url_invalido_devolve_400_e_nao_guarda(self):
        r = self.analisar("banco seguro login")
        self.assertEqual(r.status_code, 400)
        self.assertIn("erro", r.json())
        self.assertEqual(Analise.objects.count(), 0)

    def test_analise_completa(self):
        r = self.analisar("http://paypa1-seguranca.verify-account.xyz/login?id=8823")
        self.assertEqual(r.status_code, 201)
        d = r.json()
        self.assertEqual(d["nivel_risco"], "ALTO")
        self.assertGreaterEqual(d["pontuacao"], 60)
        self.assertTrue(d["motivos"])
        self.assertTrue(all(m["explicacao"] for m in d["motivos"]))
        # sem chaves configuradas, a reputação diz "Sem informação" (nunca inventa)
        self.assertEqual({c["estado"] for c in d["reputacao"]}, {"SEM_INFO"})

    @patch("analises.servicos.analisador.consultar_reputacao")
    def test_reputacao_maliciosa(self, consultar):
        consultar.return_value = [RespostaReputacao("VirusTotal", "MALICIOSO", "4 de 90 motores")]
        d = self.analisar("https://www.exemplo.com/").json()
        self.assertEqual(d["nivel_risco"], "ALTO")
        self.assertIn("REPUTACAO_MALICIOSA", [m["codigo"] for m in d["motivos"]])

    def test_visitante_ve_so_as_analises_da_sua_sessao(self):
        ident = self.analisar("https://www.exemplo.com/").json()["id"]
        self.assertEqual(self.cliente.get(f"/api/analises/{ident}/").status_code, 200)
        self.assertEqual(APIClient().get(f"/api/analises/{ident}/").status_code, 404)

    def test_historico_exige_sessao(self):
        self.assertEqual(self.cliente.get("/api/analises/").status_code, 403)

    def test_historico_mostra_so_as_minhas_e_filtra(self):
        self.cliente.force_authenticate(self.ana)
        self.analisar("http://paypa1-seguranca.verify-account.xyz/login")
        self.analisar("https://www.ipv.pt/")
        outro = APIClient()
        outro.force_authenticate(self.rui)
        self.analisar("https://www.exemplo.com/", outro)

        self.assertEqual(self.cliente.get("/api/analises/").json()["count"], 2)
        altos = self.cliente.get("/api/analises/?nivel=ALTO").json()
        self.assertEqual(altos["count"], 1)
        self.assertEqual(self.cliente.get("/api/analises/?q=ipv").json()["count"], 1)
        id_rui = Analise.objects.get(utilizador=self.rui).id
        self.assertEqual(self.cliente.get(f"/api/analises/{id_rui}/").status_code, 404)

    def test_estatisticas(self):
        self.cliente.force_authenticate(self.ana)
        self.analisar("http://paypa1-seguranca.verify-account.xyz/login")
        self.analisar("https://www.ipv.pt/")
        s = self.cliente.get("/api/estatisticas/").json()
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["por_nivel"]["ALTO"] + s["por_nivel"]["BAIXO"], 2)
        self.assertTrue(s["indicadores_mais_detetados"])


class PaginasTestes(TestCase):
    """Páginas HTML e RF13."""

    def test_paginas_publicas(self):
        for url in ["/", "/entrar/", "/registo/"]:
            self.assertEqual(self.client.get(url).status_code, 200, url)

    def test_paginas_privadas_redirecionam_para_login(self):
        for url in ["/historico/", "/dashboard/"]:
            self.assertRedirects(self.client.get(url), f"/entrar/?next={url}")

    def test_registo_e_login_com_email(self):
        r = self.client.post(
            "/registo/",
            {
                "username": "luis",
                "email": "luis@exemplo.pt",
                "password1": "Seguranca2026",
                "password2": "Seguranca2026",
            },
        )
        self.assertRedirects(r, "/")
        self.client.logout()
        r = self.client.post("/entrar/", {"username": "luis@exemplo.pt", "password": "Seguranca2026"})
        self.assertRedirects(r, "/")

    def test_registo_rejeita_email_invalido(self):
        r = self.client.post(
            "/registo/",
            {"username": "rodrigo", "email": "rodrigo@", "password1": "Seguranca2026", "password2": "Seguranca2026"},
        )
        self.assertEqual(r.status_code, 200)
        self.assertFalse(User.objects.filter(username="rodrigo").exists())
