# Escala de Severidade e Risco — SQL Injection

A ferramenta classifica cada achado com **nota (0–10)**, **severidade** e **risco consolidado**, para
apresentação direta ao cliente.

## Nota por tipo de injeção (base)

| Tipo | Nota base | Severidade típica | Impacto resumido |
|---|---|---|---|
| UNION / colunas | 9.8 | Crítica | Leitura de dados de outras tabelas via UNION SELECT |
| Erro de banco | 9.3 | Crítica | Mensagens de SQL expostas: enumeração de schema, tabelas e colunas |
| Booleano | 7.5 | Alta | Resposta alterada por condição lógica: extração binária de dados |
| Tempo | 6.8 | Alta | Atraso controlado via SLEEP/pg_sleep: extração por canal temporal |
| Aspas | 5.5 | Média | Query quebrada pela aspa: indício inicial, precisa confirmação |

A nota final é ajustada pela **confiança** da evidência (0–100) e por bônus de impacto
(parâmetro em sessão/login = +, evidência em erro de banco = +).

## Faixas

- **Crítica** — 9.0 a 10.0
- **Alta** — 7.0 a 8.9
- **Média** — 4.0 a 6.9
- **Baixa** — abaixo de 4.0

## Risco consolidado do scan

O painel mostra o nível de risco do alvo como um todo (Baixo / Moderado / Alto / Crítico),
calculado pela maior nota encontrada, pelo número de parâmetros afetados e pelo impacto agregado.
O relatório JSON exportado inclui `risk` (nível, nota, contagens por severidade, resumo executivo),
além de `impact` e `remediation` de cada achado.

## Recomendações exibidas

- **Erro/UNION**: usar consultas parametrizadas (prepared statements), nunca concatenar entrada do usuário.
- **Booleano/Tempo**: mesma correção; desabilitar mensagens de erro detalhadas em produção.
- **Aspas**: validar e escapar entradas; aplicar allowlist de tipos.
- **Geral**: WAF como camada secundária, autenticação/autorização verificada por objeto, e logs de tentativas de injeção.
