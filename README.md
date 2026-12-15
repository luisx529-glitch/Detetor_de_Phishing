# Detetor de Phishing

Plataforma web que analisa URLs e indica se podem ser phishing. O utilizador cola um URL e recebe uma pontuação de 0 a 100, um nível de risco (Baixo, Médio ou Alto) e os motivos explicados em linguagem simples.

Autores: Rodrigo Pinto e Luís Xavier.

## Funcionalidades

- Validação do formato do URL
- Análise da estrutura: HTTPS, IP em vez de domínio, subdomínios, imitação de marcas, extensões suspeitas, encurtadores, punycode, "@" no endereço, palavras suspeitas
- Verificação de redirecionamentos
- Consulta da reputação em Google Safe Browsing, VirusTotal e URLhaus
- Pontuação, nível de risco e explicação de cada motivo
- Contas de utilizador, histórico com filtros e dashboard com estatísticas
- Análise sem conta (o visitante só vê as análises da sua sessão)

## Tecnologias

Python 3.12+, Django, Django REST Framework, SQLite, Bootstrap 5 e JavaScript (`fetch`).

## Instalação (Windows)

```bash
git clone https://github.com/luisx529-glitch/Detetor_de_Phishing.git
cd Detetor_de_Phishing
python -m venv venv
venv\Scripts\activate              # Linux/Mac: source venv/bin/activate
pip install -r requirements.txt
copy .env.example .env             # Linux/Mac: cp .env.example .env
python manage.py migrate           # cria a base de dados e carrega os indicadores
python manage.py createsuperuser   # opcional, para entrar em /admin
python manage.py runserver
```

Abrir http://127.0.0.1:8000

Para ter dados de exemplo no histórico e no dashboard:

```bash
python manage.py dados_demo        # cria o utilizador demo / Demo2026! com 8 análises
```

## Configuração

As variáveis ficam no ficheiro `.env` (modelo em `.env.example`). As chaves das APIs externas são opcionais: sem elas, as três fontes aparecem como "Sem informação" e o resto da análise funciona normalmente. As instruções para obter as chaves gratuitas estão no `.env.example`.

## Testes

```bash
python manage.py test analises
```

Os testes não precisam de Internet.

## Estrutura

```
detetor/                   configuração do projeto (settings, urls)
analises/
  models.py                modelos da base de dados (6 tabelas)
  servicos/                lógica da análise
    validador.py           formato do URL
    estrutura.py           HTTPS, domínio, IP, marcas, padrões suspeitos
    redirecionamentos.py   segue redirecionamentos (só HEAD, bloqueia redes internas)
    reputacao.py           Google Safe Browsing, VirusTotal, URLhaus
    motor_risco.py         pontuação, nível e motivos
    analisador.py          junta tudo e guarda na base de dados
  api.py                   API REST
  views.py, forms.py       páginas HTML, login e registo
  migrations/              tabelas e catálogo de indicadores (pesos) e fontes
  tests.py                 testes automáticos
templates/                 páginas HTML (Bootstrap)
static/js/                 JavaScript que comunica com a API
```

## API REST

| Método | Endpoint | Função |
|---|---|---|
| POST | `/api/analises/` | corpo `{"url": "..."}`; analisa e devolve o resultado |
| GET | `/api/analises/?nivel=ALTO&q=texto&ordem=risco&page=1` | histórico do utilizador |
| GET | `/api/analises/<id>/` | detalhe de uma análise |
| GET | `/api/estatisticas/` | dados do dashboard |

Com o servidor a correr, a API também pode ser testada no browser ou no Postman.

## Regra de risco

- Cada indicador detetado soma o seu peso. Os pesos podem ser alterados em `/admin` sem mexer no código.
- Baixo: 0–29. Médio: 30–59. Alto: 60–100.
- Se uma fonte de reputação confirmar o URL como malicioso, o nível é sempre Alto.

## Segurança

- Um URL sem protocolo (ex.: `www.exemplo.pt`) recebe `https://` antes de ser analisado.
- Os redirecionamentos são seguidos só com pedidos HEAD: a página nunca é descarregada nem executada.
- A plataforma recusa contactar endereços de redes internas (127.0.0.1, 192.168.x.x…), para não poder ser usada contra a rede onde está instalada (SSRF).
