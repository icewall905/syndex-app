#!/bin/sh
# One-line Syndex stack: deploy/up.sh [compose args]   (default: up -d)
# First run creates deploy/.env from .env.example with random secrets and prints the hub login.
set -eu
cd "$(dirname "$0")"
if [ ! -f .env ]; then
  rnd() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }
  umask 077
  sed -e "s/^POSTGRES_PASSWORD=$/POSTGRES_PASSWORD=$(rnd)/" -e "s/^N8N_ENCRYPTION_KEY=$/N8N_ENCRYPTION_KEY=$(rnd)/" \
      -e "s/^SEARXNG_SECRET=$/SEARXNG_SECRET=$(rnd)/" -e "s/^LAB_TOKEN=$/LAB_TOKEN=$(rnd)/" \
      -e "s/^WAZUH_AGENT_TOKEN=$/WAZUH_AGENT_TOKEN=$(rnd)/" -e "s/^DASHBOARD_PASSWORD=$/DASHBOARD_PASSWORD=$(rnd)/" \
      .env.example > .env
  [ -d ../site ] && sed -i.bak 's|^SYNDEX_SITE=.*|SYNDEX_SITE=../site|' .env && rm -f .env.bak
  echo "created deploy/.env (mode 600); hub login: $(sed -n 's/^DASHBOARD_USER=//p' .env) / $(sed -n 's/^DASHBOARD_PASSWORD=//p' .env)"
fi
[ $# -gt 0 ] || set -- up -d
docker compose "$@"
if [ "$1" = up ]; then
  echo "hub: http://localhost:$(sed -n 's/^HUB_PORT=//p' .env)  n8n: $(sed -n 's/^N8N_URL=//p' .env)  next: deploy/README.md"
fi
