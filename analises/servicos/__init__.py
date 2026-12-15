"""
Serviços de análise de URLs.

Fluxo (ver diagrama de arquitetura):
    validador -> estrutura -> redirecionamentos -> reputacao -> motor_risco
O ponto de entrada é analisador.executar_analise().
"""
