#!/usr/bin/env bash
# instalar-kali.sh - instala o scanner de SQLi com bypass de WAF no Kali Linux.
# Uso: bash instalar-kali.sh
set -euo pipefail

DEST="${1:-$HOME/SQLi-Kali}"
URL_BASE="$(cd "$(dirname "$0")" && pwd)"

echo "==> Instalando scanner em $DEST"
mkdir -p "$DEST"
cp -f "$URL_BASE/sqli-kali.py" "$DEST/sqli-kali.py"
cp -f "$URL_BASE/instalar-kali.sh" "$DEST/instalar-kali.sh"
if [ -f "$URL_BASE/sqli-proxy.mjs" ]; then
  cp -f "$URL_BASE/sqli-proxy.mjs" "$DEST/sqli-proxy.mjs"
fi
chmod +x "$DEST/sqli-kali.py" "$DEST/instalar-kali.sh"

if command -v python3 >/dev/null 2>&1; then
  echo "==> python3: $(python3 --version)"
else
  echo "!! python3 nao encontrado. Instale com: sudo apt install -y python3"
fi

if command -v node >/dev/null 2>&1; then
  echo "==> node: $(node --version) (proxy local para alvos sem CORS)"
else
  echo "!! node nao encontrado (opcional). Instale com: sudo apt install -y nodejs"
fi

cat > "$DEST/sqli" <<'EOF'
#!/usr/bin/env bash
exec python3 "$(dirname "$0")/sqli-kali.py" "$@"
EOF
chmod +x "$DEST/sqli"

cat > "$DEST/sqli-proxy" <<'EOF'
#!/usr/bin/env bash
exec node "$(dirname "$0")/sqli-proxy.mjs" "$@"
EOF
chmod +x "$DEST/sqli-proxy"

cat <<EOF

Instalacao concluida.

Uso:
  $DEST/sqli -u "https://alvo.com/pagina?id=1"
  $DEST/sqli -u "https://alvo.com/pagina?id=1" --bypass --tamper comentarios,case,espacos
  $DEST/sqli -u "https://alvo.com/login" -m POST --cookie "PHPSESSID=..." --delay 1

Proxy local (use na interface web para alvos sem CORS):
  $DEST/sqli-proxy            # escuta em http://127.0.0.1:8787/proxy

Variáveis:
  export PATH="$DEST:\$PATH"   # deixa os comandos 'sqli' e 'sqli-proxy' disponiveis

EOF
echo "Feito. Arquivos em $DEST"
