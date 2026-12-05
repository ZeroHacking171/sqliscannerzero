# Scanner SQLi — Kali Linux

Ferramenta de scan de SQL Injection com bypass de WAF/firewall, escaneamento de alvos
sem CORS liberado e relatorio de gravidade (risco) pronto para apresentacao ao cliente.

## Gravidade (risco) do alvo

O scanner calcula uma nota de 0 a 10 por vulnerabilidade e uma nota final do alvo,
com resumo executivo pronto para apresentacao:

- `critica` (>= 9.0), `alta` (>= 7.0), `media` (>= 4.0), `baixa` (< 4.0)
- Cada achado traz `score`, `severity`, `impact` (consequencia tecnica) e `remediation` (correcao)
- O relatorio JSON exportado contem o bloco `risk` com a nota final, contagem por nivel
  e os pontos mais criticos (hotspots)

## Instalacao

```bash
cd ~/SQLi-Kali
bash instalar-kali.sh
export PATH="$HOME/SQLi-Kali:$PATH"
```

O instalador tambem cria o comando `sqli-proxy` (proxy local em Node, sem dependencias),
usado para acessar alvos que nao liberam CORS.

## Uso

```bash
sqli -u "https://alvo.com/pagina?id=1"
sqli -u "https://alvo.com/pagina?id=1" --bypass --tamper comentarios,case,espacos --delay 0.5
sqli -u "https://alvo.com/pagina?id=1" --report relatorio.json
```

### Opcoes principais

- `--bypass` ativa o modulo de evasion (rotacao de cabecalhos, cabecalhos de proxy,
  ofuscacao de payload, retry automatico em caso de bloqueio e respeito ao Retry-After)
- `--tamper` seleciona as tecnicas: `comentarios`, `case`, `espacos`, `urlencode`,
  `unicode`, `concat`, `aspas`, `keyword`
- `--delay` intervalo entre requisicoes (segundos)
- `--retries` tentativas extras quando a requisicao e bloqueada
- `--proxy` usa o proxy local (Node) para alvos sem CORS liberado
- `--method GET|POST`, `--param nome=valor` (repetivel), `--timeout`, `--out`

## Proxy local (alvos sem CORS)

```bash
node sqli-proxy.mjs --port 8787
```

No scanner web, escolha o transporte "Proxy local (Node)" e informe
`http://127.0.0.1:8787/proxy`. O modo "Automatico" tenta direto e cai para o proxy
quando o navegador bloqueia a requisicao.

## Aviso legal

Use apenas em sistemas que voce tem autorizacao formal para testar. O pentest precisa
de um termo de autorizacao assinado pelo cliente.
