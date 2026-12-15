# Detetor de Phishing

Projeto Integrado (TPSI, ESTGL 2026). Grupo: Rodrigo Pinto (n.º 33324) e Luís Xavier (n.º 33329).

O utilizador cola um URL e a plataforma devolve um nível de risco (Baixo, Médio ou Alto), uma pontuação de 0 a 100 e os motivos explicados em linguagem simples.

## Como correr (Windows)

```bash
cd Detetor_de_Phishing
python -m venv venv
venv\Scripts\activate          # Linux/Mac: source venv/bin/activate
pip install -r requirements.txt
copy .env.example .env         # Linux/Mac: cp .env.example .env
python manage.py migrate       # cria a base de dados e carrega os indicadores
python manage.py createsuperuser   # opcional, para entrar em /admin
python manage.py runserver
```

Abrir http://127.0.0.1:8000

Para a demonstração ter dados (histórico e dashboard preenchidos):

```bash
python manage.py dados_demo     # cria o utilizador demo / Demo2026! com 8 análises
```

## Demonstração do Entregável 3 (menu "Sistema")

| Tarefa | Página | O que se mostra a funcionar |
|---|---|---|
| 1.1 Wireframes e Mockups | /sistema/ | Mapa dos 8 ecrãs com ligação para cada ecrã real |
| 1.2 Diagrama da Base de Dados | /sistema/base-de-dados/ | Diagrama ER gerado dos modelos, tabelas, campos, tipos, PK/FK, relações, n.º de registos e o SQL real do SQLite |
| 1.3 Diagrama de Arquitetura | /sistema/arquitetura/ | Diagrama + estado ao vivo de cada camada + botões que chamam a API REST e as APIs externas e mostram a resposta JSON |

Testes automáticos (não precisam de Internet):

```bash
python manage.py test analises sistema
```

## Estrutura

```
detetor/                 configuração do projeto (settings, urls)
analises/
  models.py              7 tabelas do diagrama ER
  servicos/              lógica da análise
    validador.py         RF1, RF2  formato do URL
    estrutura.py         RF3–RF6   HTTPS, domínio, IP, marcas, padrões suspeitos
    redirecionamentos.py RF7       segue redirecionamentos (só HEAD, bloqueia redes internas)
    reputacao.py         RF8       Google Safe Browsing, VirusTotal, URLhaus
    motor_risco.py       RF9, RF10 pontuação, nível e motivos
    analisador.py        junta tudo e guarda na base de dados
  api.py                 API REST (Django REST Framework)
  views.py, forms.py     páginas HTML e login/registo (RF13)
  migrations/0002_...    catálogo de indicadores (pesos) e fontes
  tests.py               testes automáticos
sistema/                 páginas de demonstração do Entregável 3 (1.1, 1.2, 1.3)
templates/               páginas HTML (Bootstrap)
static/js/               JavaScript que comunica com a API (fetch)
```

## API REST

| Método | Endpoint | Função | RF |
|---|---|---|---|
| POST | `/api/analises/` | corpo `{"url": "..."}`; analisa e devolve o resultado | RF1–RF10 |
| GET | `/api/analises/?nivel=ALTO&q=texto&ordem=risco&page=1` | histórico do utilizador | RF11 |
| GET | `/api/analises/<id>/` | detalhe de uma análise | RF11 |
| GET | `/api/estatisticas/` | dados do dashboard | RF12 |

Com o servidor a correr, a API também pode ser testada no browser (o DRF mostra uma página de teste) ou no Postman.

## Regra de risco

- Cada indicador detetado soma o seu peso. Os pesos estão na tabela Indicador e podem ser alterados em /admin sem mexer no código.
- Baixo: 0–29. Médio: 30–59. Alto: 60–100.
- Se uma fonte de reputação confirmar o URL como malicioso, o nível é sempre Alto.

## APIs externas

Sem chaves no `.env`, as três fontes aparecem como "Sem informação" e a análise funciona na mesma. Para as ativar, criem as chaves gratuitas (as instruções estão em `.env.example`).

## Decisões a explicar na apresentação

- Um URL colado sem protocolo (ex.: `www.exemplo.pt`) recebe `https://` antes de ser analisado.
- O verificador de redirecionamentos só faz pedidos HEAD: nunca descarrega nem executa a página.
- Também recusa contactar endereços de redes internas (127.0.0.1, 192.168.x.x…), para a plataforma não poder ser usada contra a rede onde está instalada (SSRF).
- Um visitante sem conta pode analisar URLs. Só vê as análises da sua própria sessão e não tem histórico nem dashboard.
