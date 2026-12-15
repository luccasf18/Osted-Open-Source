#!/usr/bin/env bash
# Sets up a fresh Ubuntu 22.04/24.04 VPS to run Osted. Safe to run again (idempotent).
#
#   sudo bash setup-vps.sh seu-dominio.duckdns.org
#
# What it does:
#   0. refuses to run if ports 80/443 are taken (other sites live here)
#   1. installs basic tools (does not upgrade the rest of the system)
#   2. installs Docker (from Ubuntu's own repositories)
#   3. adds firewall rules for Osted only (never enables, resets or removes rules)
#   4. generates the secrets (.env) once, for production
#   5. builds and starts everything with HTTPS
#   6. schedules a daily database backup (keeps 7 days)
set -euo pipefail

DOMAIN="${1:-}"
if [[ -z "$DOMAIN" ]]; then
  echo "Uso: sudo bash setup-vps.sh SEU_DOMINIO   (ex.: meu-osted.duckdns.org)" >&2
  exit 1
fi
if [[ $EUID -ne 0 ]]; then
  echo "Rode como root: sudo bash setup-vps.sh $DOMAIN" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# This server may already host other sites. Never take ports 80/443 from them.
busy="$(ss -tlnpH 2>/dev/null | awk '$4 ~ /:(80|443)$/ {print $4, $6}')"
if [[ -n "$busy" ]]; then
  echo "PARADO, nada foi alterado: as portas 80/443 ja estao em uso nesta VPS:" >&2
  echo "$busy" >&2
  echo "Os seus outros sites usam essas portas. O Osted precisa entrar ATRAS do servidor web" >&2
  echo "que ja existe (nginx, Apache, painel...). Veja 'VPS que ja tem outros sites' em docs/HOSPEDAGEM.md." >&2
  exit 2
fi
DEPLOY="$ROOT/deploy"
step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

step "Instalando dependencias basicas"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -yq ufw curl ca-certificates

step "Instalando Docker"
if ! command -v docker >/dev/null; then
  apt-get install -yq docker.io docker-compose-v2
fi
systemctl enable --now docker

step "Configurando o firewall"
SSH_PORT="$(ss -tlnp 2>/dev/null | awk '/sshd/ {sub(/.*:/,"",$4); print $4; exit}')"
SSH_PORT="${SSH_PORT:-22}"
ufw allow "$SSH_PORT"/tcp comment 'SSH'
ufw allow 80/tcp comment 'HTTP (certificado)'
ufw allow 443/tcp comment 'HTTPS'
ufw allow 443/udp comment 'HTTP/3'
ufw allow 7881/tcp comment 'LiveKit TCP'
ufw allow 3478/udp comment 'LiveKit TURN'
ufw allow 50000:50100/udp comment 'LiveKit midia'
if ufw status | grep -q "Status: active"; then
  echo "Firewall ja ativo: regras do Osted adicionadas, nenhuma regra existente foi alterada."
else
  echo "AVISO: o firewall (ufw) esta desligado e foi mantido desligado, para nao bloquear outros servicos."
  echo "       As regras do Osted ficaram registradas e passam a valer se um dia voce ativar o ufw."
fi

step "Descobrindo o IP publico"
# Asks api.ipify.org which IP this VPS has on the internet (falls back to the local address).
PUBLIC_IP="$(curl -4fsS --max-time 10 https://api.ipify.org || hostname -I | awk '{print $1}')"
echo "IP publico: $PUBLIC_IP"
DNS_IP="$(getent ahostsv4 "$DOMAIN" | awk 'NR==1{print $1}')"
if [[ "$DNS_IP" != "$PUBLIC_IP" ]]; then
  echo "AVISO: $DOMAIN aponta para '${DNS_IP:-nada}', mas o IP desta VPS e $PUBLIC_IP." >&2
  echo "       O HTTPS so funciona depois que o dominio apontar para $PUBLIC_IP." >&2
  read -r -p "Continuar mesmo assim? [s/N] " ok
  [[ "$ok" =~ ^[sS]$ ]] || exit 1
fi

step "Gerando os segredos (.env)"
cd "$DEPLOY"
if [[ ! -f .env ]]; then
  sh gen-env.sh
fi
setenv() {
  if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi
}
setenv OSTED_DOMAIN "$DOMAIN"
setenv OSTED_PUBLIC_API_URL "https://$DOMAIN"
setenv OSTED_LIVEKIT_PUBLIC_URL "wss://$DOMAIN"
setenv OSTED_LIVEKIT_NODE_IP "$PUBLIC_IP"
setenv OSTED_TRUST_PROXY 1
chmod 600 .env

step "Construindo e subindo o Osted (a primeira vez demora alguns minutos)"
docker compose --profile prod up -d --build
docker compose ps

step "Agendando backup diario do banco (03:30, guarda 7 dias)"
mkdir -p /var/backups/osted
chmod 700 /var/backups/osted
cat > /etc/cron.d/osted-backup <<EOF
30 3 * * * root cd $DEPLOY && docker compose exec -T postgres pg_dump -U osted_owner -Fc osted > /var/backups/osted/osted-\$(date +\%F).dump && find /var/backups/osted -name '*.dump' -mtime +7 -delete
EOF
chmod 644 /etc/cron.d/osted-backup

step "Testando"
for i in $(seq 1 30); do
  if curl -fsS --max-time 5 "https://$DOMAIN/healthz" >/dev/null 2>&1; then
    printf '\n\033[1;32mOsted no ar em https://%s\033[0m\n' "$DOMAIN"
    echo "Agora gere os apps para o seu dominio: no GitHub, Actions > Instaladores > Run workflow"
    echo "com o dominio $DOMAIN (veja 'Apps' em docs/HOSPEDAGEM.md)."
    echo "Crie a sua conta primeiro: a primeira conta criada vira a dona do Osted."
    exit 0
  fi
  sleep 4
done
echo "O HTTPS ainda nao respondeu. Veja: cd $DEPLOY && docker compose logs caddy" >&2
exit 1
