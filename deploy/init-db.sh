#!/bin/sh
# db-init service (deploy/docker-compose.yml): the same steps as `tools/deploy.sh init` / `sql`, against the stack's Postgres.
set -eu
cd /opt/syndex
until pg_isready -q; do sleep 1; done
export PGOPTIONS="-c client_min_messages=warning"
PSQL="psql -X -q -v ON_ERROR_STOP=1"
# deploy order: the SQL_FILES line of tools/deploy.sh (tools/sql_selftest.sh reads the same line)
files=$(sed -n 's/^SQL_FILES=(\(.*\))$/\1/p' tools/deploy.sh)
[ -n "$files" ] || { echo "db-init: no SQL_FILES line in tools/deploy.sh" >&2; exit 1; }
python3 tools/siteconf.py sql | $PSQL >/dev/null
echo "site settings loaded from $(python3 tools/siteconf.py path)"
if [ "$(psql -X -At -c "SELECT to_regclass('lab_agent') IS NULL")" = t ]; then
  # first install: files use each other's tables, so a tolerant pass creates everything before the strict one
  for f in $files; do PGOPTIONS="$PGOPTIONS -c check_function_bodies=off" psql -X -q -f "$f" >/dev/null 2>&1 || true; done
  echo "bootstrap pass done (errors expected), strict pass follows"
fi
for f in $files; do $PSQL -f "$f"; echo "applied $f"; done
for f in $(ls /site/sql/*.sql 2>/dev/null | sort); do $PSQL -f "$f"; echo "applied site $f"; done
# the hub and the worker send these; the SQL checks them (lab_settings / wazuh_agent_settings webhook_token)
$PSQL -v lab="$LAB_TOKEN" -v wazuh="$WAZUH_AGENT_TOKEN" <<'SQL'
INSERT INTO lab_settings (key, value) VALUES ('webhook_token', :'lab') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
INSERT INTO wazuh_agent_settings (key, value) VALUES ('webhook_token', :'wazuh') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
INSERT INTO lab_settings (key, value)
SELECT slug || '.runtime', 'native' FROM unnest(ARRAY['assistant','dispatcher','matrix','scout','wazuh']) slug
ON CONFLICT (key) DO NOTHING;
INSERT INTO lab_native_schedule (slug) VALUES ('status'), ('overseer'), ('wiki') ON CONFLICT (slug) DO NOTHING;
SQL
echo "db-init done"
