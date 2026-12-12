#!/usr/bin/env bash
# One-time setup on a fresh Ubuntu VM (Oracle Always Free / GCP e2-micro).
# Usage: RELAY_DOMAIN=mylocker.duckdns.org bash setup-vm.sh
set -euo pipefail
: "${RELAY_DOMAIN:?Set RELAY_DOMAIN, e.g. RELAY_DOMAIN=mylocker.duckdns.org}"

# Docker
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER" || true
fi

mkdir -p "$HOME/secureapplocker-relay/deploy"
cd "$HOME/secureapplocker-relay"
# Fetch deploy files from the public raw URLs if present, else expect local copies.
for f in docker-compose.prod.yml Caddyfile; do
  if [ ! -f "deploy/$f" ]; then
    curl -fsSL "https://raw.githubusercontent.com/biplopbipu300/SecureAppLockerbybiplop/main/deploy/$f" -o "deploy/$f" || {
      echo "Could not download deploy/$f (private repo?). Copy the deploy/ folder to this VM manually."; exit 1; }
  fi
done
echo "RELAY_DOMAIN=$RELAY_DOMAIN" > .env

# Oracle Ubuntu images ship restrictive iptables; open 80/443 (also open them
# in the cloud console security list / firewall rules).
sudo iptables -I INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || true
sudo iptables -I INPUT -p tcp --dport 443 -j ACCEPT 2>/dev/null || true
command -v netfilter-persistent >/dev/null 2>&1 && sudo netfilter-persistent save || true

sudo docker compose -f deploy/docker-compose.prod.yml up -d
echo "Relay starting. Open https://$RELAY_DOMAIN and create your admin account."
echo "Health: curl https://$RELAY_DOMAIN/healthz"
