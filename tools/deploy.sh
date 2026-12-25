#!/usr/bin/env bash
# Deploy pieces of the Agents hub. Hosts, paths and names come from the site config (tools/siteconf.py).
#   tools/deploy.sh init              first install: hub files + dirs, all SQL, then print the tokens for the hub .env
#   tools/deploy.sh static            static/ + site config -> hub host (no restart)
#   tools/deploy.sh server            server.py + site config -> hub host + restart the hub's own container
#   tools/deploy.sh metrics           install the metrics receiver and Prometheus alongside the hub
#   tools/deploy.sh preview static|server|metrics  compare proposed hub files to the live hub
#   tools/deploy.sh verify static|server|metrics   print live hashes and check liveness and readiness
#   tools/deploy.sh metrics-enroll AGENT [HTTPS_ORIGIN]   register an agent; redirect stdout to a mode-600 file
#   tools/deploy.sh sql [file ...]    apply SQL to the database host (default: all schemas + site/sql/*.sql), copy to hub src/
#   tools/deploy.sh settings          load the site settings the SQL functions read (syndex.toml -> lab_settings 'site.*')
#   tools/deploy.sh src               copy SQL schemas to hub src/ (reference copy only)
#   tools/deploy.sh worker            cmdb_worker.py + health_engine.py + collectors + site config + systemd units -> worker host
#   tools/deploy.sh topology          topology_refresh.py + collectors + site config + its timer -> jumphost
#   tools/deploy.sh scout-watch       stage the native Scout Watch service and timer on the jumphost
#   tools/deploy.sh gate              the jumphost gate of the hub's read-only SSH executor (key, forced command, config)
#   tools/deploy.sh health            validate site/health/checks/*.toml and make the deployed checks equal to them
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
[ -z "${SYNDEX_RENDERED:-}" ] && [ -f "$(dirname "$0")/../site/values.tsv" ] && exec python3 "$(dirname "$0")/sitevals.py" run "$0" "$@"
set -euo pipefail
cd "$(dirname "$0")/.."
eval "$(python3 tools/siteconf.py env)"
CONF=$(python3 tools/siteconf.py path)
backup() { ssh $HUB "mkdir -p $DIR/backup-$(date +%Y%m%d) && cp -a $DIR/$1 $DIR/backup-$(date +%Y%m%d)/ 2>/dev/null || true"; }
site_conf() { ssh $HUB "mkdir -p $DIR/data"; scp -q "$CONF" $HUB:$DIR/data/site.toml
              ssh $HUB "chmod 644 $DIR/data/site.toml"; }   # no secrets in it
# public schema, in apply order (tools/sql_selftest.sh reads this line)
SQL_FILES=(sql/patching.sql sql/health.sql sql/wazuh_agent.sql sql/cve_intel.sql sql/matrix_native.sql sql/lab_agent.sql sql/kuma_agent.sql sql/incidents.sql sql/cmdb_operations.sql sql/cmdb_topology.sql sql/overseer.sql sql/scout.sql sql/scout_inventory.sql sql/status.sql sql/wiki.sql sql/wiki_shadow.sql sql/native_agents.sql sql/wiki_native.sql sql/assistant_native.sql sql/agent_api.sql sql/ssh_native.sql sql/repair_native.sql)
HUB_MODULES=(hub/server.py hub/syndex_reporting.py hub/native_agents.py hub/ssh_guard.py hub/repair_templates.py hub/scout_nightly.py hub/scout_watch.py hub/wazuh_native.py hub/cve_intel.py hub/mitigation_catalog.py hub/matrix_native.py hub/run_story.py)
psql_q() { echo "$1" | ssh $DB "su - postgres -c 'psql -d $DB_NAME -X -q -At -v ON_ERROR_STOP=1'"; }
# syndex.toml values the SQL functions read (lab_site() in sql/patching.sql); idempotent upsert, also before every apply
site_settings() { python3 tools/siteconf.py sql | ssh $DB "su - postgres -c 'psql -d $DB_NAME -X -q -v ON_ERROR_STOP=1'" >/dev/null
                  echo "site settings loaded"; }
apply_sql() {
  local files=("$@")
  site_settings
  if [ ${#files[@]} -eq 0 ]; then
    files=("${SQL_FILES[@]}")
    # site-specific SQL (private site repo), applied after the schemas in name order
    [ -d site/sql ] && while IFS= read -r f; do files+=("$f"); done < <(ls site/sql/*.sql 2>/dev/null | sort)
  fi
  ssh $HUB "mkdir -p $DIR/src"
  for f in "${files[@]}"; do b=$(basename "$f")
    scp -q "$f" $DB:/tmp/$b
    ssh $DB "chmod 644 /tmp/$b"
    ssh $DB "su - postgres -c 'psql -d $DB_NAME -v ON_ERROR_STOP=1 -q -f /tmp/$b'"
    echo "applied $b"
    scp -q "$f" $HUB:$DIR/src/$b; done
}
# first install only: files use each other's tables, so a tolerant pass creates everything before apply_sql runs strict
bootstrap_sql() {
  for f in "${SQL_FILES[@]}"; do b=$(basename "$f")
    scp -q "$f" $DB:/tmp/$b; ssh $DB "chmod 644 /tmp/$b"
    ssh $DB "su - postgres -c \"PGOPTIONS='-c check_function_bodies=off' psql -d $DB_NAME -q -f /tmp/$b\" >/dev/null 2>&1" || true
  done; echo "bootstrap pass done (errors expected), strict pass follows"
}
generate_rules() {
    local policy_args=()
    if [[ -f site/health/resource-policy.toml ]]; then
        policy_args=(--site-policy site/health/resource-policy.toml)
    fi
    cat hub/metrics/resource-alerts.yml
    python3 hub/metrics/resource_policy.py "${policy_args[@]}"
}

preview_file() {
    local source="$1" destination="$2" remote_hash local_hash command
    printf -v command 'if test -f %q; then sha256sum -- %q; else echo missing; fi' "$DIR/$destination" "$DIR/$destination"
    remote_hash=$(ssh -n "${preview_ssh[@]}" $HUB "$command")   # -n: ssh must not read the file list the caller loops over
    remote_hash=${remote_hash%% *}
    local_hash=$(sha256sum -- "$source")
    local_hash=${local_hash%% *}
    if [[ "$remote_hash" != "$local_hash" ]]; then
        printf '%s  %s -> %s\n' "$destination" "$remote_hash" "$local_hash"
        drift=1
    elif [[ "$mode" = verify ]]; then
        printf '%s  %s\n' "$destination" "$remote_hash"
    fi
}

preview() (
    local component="$1" mode="$2" file generated drift=0 socket_dir
    local -a preview_ssh
    case "$component" in static|server|metrics) ;; *) echo 'Usage: tools/deploy.sh preview static|server|metrics' >&2; return 2 ;; esac
    socket_dir=$(mktemp -d)
    preview_ssh=(-o ControlMaster=auto -o ControlPersist=15 -o "ControlPath=$socket_dir/ssh")
    trap 'ssh "${preview_ssh[@]}" -O exit $HUB >/dev/null 2>&1 || true; rm -rf "$socket_dir"' EXIT
    printf 'Target %s:%s\n' "$HUB" "$DIR"
    local repo="${SYNDEX_ROOT:-.}" rev
    if rev=$(git -C "$repo" rev-parse --short HEAD 2>/dev/null); then
        printf 'Source commit %s\n' "$rev"
        if [[ -n $(git -C "$repo" status --porcelain --untracked-files=no) ]]; then
            echo 'Source has uncommitted changes. This comparison uses the working files.'
        fi
    fi
    if [[ -e "$repo/site/.git" ]] && rev=$(git -C "$repo/site" rev-parse --short HEAD 2>/dev/null); then
        printf 'Site commit %s\n' "$rev"
    fi
    if [[ "$component" != server ]]; then
        while IFS= read -r -d '' file; do
            preview_file "$file" "${file#hub/}"
        done < <(find hub/static -type f -print0 | sort -z)
    fi
    if [[ "$component" != static ]]; then
        for file in "${HUB_MODULES[@]}"; do preview_file "$file" "${file#hub/}"; done
    fi
    preview_file "$CONF" data/site.toml
    case "$component" in
      static) echo 'Deploy copies static and site config without a restart. Static backup is in backup-YYYYMMDD.' ;;
      server) echo 'Deploy restarts the hub container. Server backup is in backup-YYYYMMDD.' ;;
      metrics)
        generated="$socket_dir/resource-alerts.yml"
        generate_rules > "$generated"
        preview_file "$generated" metrics/resource-alerts.yml
        preview_file hub/metrics.compose.yml metrics.compose.yml
        preview_file hub/metrics/receiver.py metrics/receiver.py
        preview_file hub/metrics/prometheus.yml metrics/prometheus.yml
        echo 'Deploy recreates the hub and metrics sidecars. Restore backed-up rules and Compose files from metrics-backup.*.'
        ;;
    esac
    if [[ "$mode" = verify ]]; then
        local health_code
        health_code='from urllib.request import urlopen; from sys import argv; [print(urlopen("http://127.0.0.1:" + argv[1] + path, timeout=10).read().decode()) for path in ("/healthz", "/readyz")]'
        ssh "${preview_ssh[@]}" $HUB "docker exec $HUB_CONTAINER python -c '$health_code' $HUB_PORT"
        return "$drift"
    fi
)
case "${1:-}" in
  preview|verify) preview "${2:-}" "$1";;
  init) ssh $HUB "mkdir -p $DIR/src $DIR/data $DIR/static"
        ssh $HUB "test -f $DIR/docker-compose.yml" || scp -q hub/docker-compose.yml $HUB:$DIR/docker-compose.yml
        scp -q hub/Dockerfile hub/.dockerignore $HUB:$DIR/
        ssh $HUB "test -f $DIR/.env" || scp -q hub/.env.example $HUB:$DIR/.env
        ssh $HUB "chmod 600 $DIR/.env"
        scp -q "${HUB_MODULES[@]}" $HUB:$DIR/; scp -rq hub/static/. $HUB:$DIR/static/; site_conf
        site_settings; bootstrap_sql; apply_sql
        psql_q "INSERT INTO lab_settings (key,value)
          SELECT slug || '.runtime','native' FROM unnest(ARRAY['assistant','dispatcher','matrix','scout','wazuh']) slug
          ON CONFLICT (key) DO NOTHING;
          INSERT INTO lab_native_schedule (slug) VALUES ('status'),('overseer'),('wiki') ON CONFLICT (slug) DO NOTHING;" >/dev/null
        echo "--- fill in $DIR/.env on the hub host ($HUB), then: cd $DIR && docker compose up -d"
        echo "LAB_TOKEN=$(psql_q "SELECT value FROM lab_settings WHERE key = 'webhook_token'")"
        echo "WAZUH_AGENT_TOKEN=$(psql_q "SELECT value FROM wazuh_agent_settings WHERE key = 'webhook_token'")"
        echo "DASHBOARD_USER=<you>  DASHBOARD_PASSWORD=<a long password>";;
  static) backup static; scp -rq hub/static/. $HUB:$DIR/static/; site_conf; echo "static deployed";;
  server) for file in "${HUB_MODULES[@]}"; do backup "${file#hub/}"; done
          scp -q "${HUB_MODULES[@]}" $HUB:$DIR/; site_conf
          ssh $HUB "cd $DIR && docker compose restart $HUB_CONTAINER"; echo "server deployed";;
  metrics)
          ssh $HUB "cd $DIR && test -f docker-compose.yml && mkdir -p metrics"
          ssh $HUB "cd $DIR && backup_dir=\$(mktemp -d ./metrics-backup.XXXXXXXX) &&
            for item in ${HUB_MODULES[*]//hub\//} metrics.compose.yml metrics; do
              if test -e \"\$item\"; then cp -a \"\$item\" \"\$backup_dir/\" || exit; fi
            done && echo \"Metrics deployment backup: \$backup_dir\""
          scp -q hub/metrics.compose.yml $HUB:$DIR/metrics.compose.yml
          rules=$(mktemp)
          trap 'rm -f "$rules"' EXIT
          generate_rules > "$rules"
          scp -q hub/metrics/{receiver.py,prometheus.yml} $HUB:$DIR/metrics/
          scp -q "$rules" $HUB:$DIR/metrics/resource-alerts.yml
          scp -rq hub/static/. $HUB:$DIR/static/
          site_conf
          ssh $HUB "cd $DIR && docker compose -f docker-compose.yml -f metrics.compose.yml config -q && docker compose -f docker-compose.yml -f metrics.compose.yml pull metrics-receiver metrics-prometheus"
          scp -q "${HUB_MODULES[@]:1}" $HUB:$DIR/
          scp -q hub/server.py $HUB:$DIR/server.py.new
          ssh $HUB "cd $DIR && mv server.py.new server.py && docker compose -f docker-compose.yml -f metrics.compose.yml up -d --force-recreate syndex-hub metrics-receiver metrics-prometheus"
          ;;
  metrics-enroll)
          agent=${2:-}; origin=${3:-$(python3 tools/siteconf.py get site.hub_url)}
          [[ $# -ge 2 && $# -le 3 && $agent =~ ^[a-z0-9][a-z0-9._-]{0,62}$ && $origin =~ ^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/?$ ]] || {
            echo 'Usage: tools/deploy.sh metrics-enroll AGENT [HTTPS_ORIGIN]' >&2
            exit 2
          }
          ssh $HUB "cd $DIR && docker compose -f docker-compose.yml -f metrics.compose.yml exec -T metrics-receiver python /app/receiver.py enroll '$agent' '$origin'"
          ;;
  sql) shift; apply_sql "$@";;
  settings) site_settings;;
  src) scp -q sql/*.sql tools/kuma_backfill.py $HUB:$DIR/src/; echo "src copied";;
  worker) ssh $WORKER "mkdir -p /usr/local/lib/agents-cmdb /etc/agents-cmdb"
          ssh $WORKER "test -s /etc/agents-cmdb/worker.env" || { echo "worker: /etc/agents-cmdb/worker.env is missing on $WORKER; create it first (docs/SETUP.md, step 8)" >&2; exit 1; }
          ssh $WORKER "mkdir -p /usr/local/lib/agents-cmdb/backup-$(date +%Y%m%d) && cp -a /usr/local/lib/agents-cmdb/*.py /usr/local/lib/agents-cmdb/backup-$(date +%Y%m%d)/ 2>/dev/null || true"
          scp -q tools/cmdb_worker.py tools/health_engine.py tools/health_autosave.sh tools/collect_inventory.py tools/topology_refresh.py tools/patch_agent.py tools/siteconf.py $WORKER:/usr/local/lib/agents-cmdb/
          scp -q "$CONF" $WORKER:/etc/agents-cmdb/syndex.toml; ssh $WORKER "chmod 644 /etc/agents-cmdb/syndex.toml"   # read by DynamicUser units; no secrets
          # agents-cmdb-topology.* belongs on the jumphost (docs/OPERATIONS.md "CMDB worker"), not on the worker host
          units=$(ls tools/systemd/agents-cmdb-*.service tools/systemd/agents-cmdb-*.timer | grep -v topology)
          scp -q $units $WORKER:/etc/systemd/system/
          timers=$(for u in $units; do case $u in *.timer) basename "$u";; esac; done | tr '\n' ' ')
          # LoadCredential needs the file to exist; secrets for ${NAME} header placeholders go here (KEY=value)
          ssh $WORKER "install -m 600 /dev/null /etc/agents-cmdb/health.env.new && [ -f /etc/agents-cmdb/health.env ] || mv /etc/agents-cmdb/health.env.new /etc/agents-cmdb/health.env; rm -f /etc/agents-cmdb/health.env.new; systemctl daemon-reload && systemctl enable --now $timers"
          echo "worker deployed, timers enabled: $timers(journalctl -u agents-cmdb-health on the worker host)";;
  topology) # the topology refresh runs on the jumphost (it SSHes to PVE nodes, the router and Traefik directly)
          ssh $JUMP "test -s /etc/agents-cmdb.env" || { echo "topology: /etc/agents-cmdb.env (LAB_TOKEN=...) is missing on $JUMP (docs/OPERATIONS.md \"CMDB worker\")" >&2; exit 1; }
          ssh $JUMP "mkdir -p /usr/local/lib/agents-cmdb /etc/agents-cmdb && mkdir -p /usr/local/lib/agents-cmdb/backup-$(date +%Y%m%d) && cp -a /usr/local/lib/agents-cmdb/*.py /usr/local/lib/agents-cmdb/backup-$(date +%Y%m%d)/ 2>/dev/null || true"
          scp -q tools/topology_refresh.py tools/collect_inventory.py tools/siteconf.py $JUMP:/usr/local/lib/agents-cmdb/
          scp -q "$CONF" $JUMP:/etc/agents-cmdb/syndex.toml; ssh $JUMP "chmod 644 /etc/agents-cmdb/syndex.toml"
          scp -q tools/systemd/agents-cmdb-topology.service tools/systemd/agents-cmdb-topology.timer $JUMP:/etc/systemd/system/
          ssh $JUMP "systemctl daemon-reload && systemctl enable --now agents-cmdb-topology.timer"
          echo "topology deployed to the jumphost (next run: systemctl list-timers agents-cmdb-topology.timer)";;
  scout-watch)
          ssh "$JUMP" 'test -s /etc/agents-cmdb.env && test -s /etc/agents-cmdb/syndex.toml &&
            test -f /usr/local/lib/agents-cmdb/topology_refresh.py && test -x /usr/bin/nmap'
          scp -q hub/scout_watch.py tools/scout_watch_worker.py "$JUMP:/usr/local/lib/agents-cmdb/"
          scp -q tools/systemd/syndex-scout-watch.service tools/systemd/syndex-scout-watch.timer "$JUMP:/etc/systemd/system/"
          ssh "$JUMP" 'systemctl daemon-reload'
          echo "Scout Watch staged on the jumphost. Activate after switching ownership in PostgreSQL.";;
  gate) # hub key -> jumphost agent account, forced to ssh_gate.py (docs/OPERATIONS.md "Native SSH executor")
          gate_conf=$(python3 -c 'import json, sys; sys.path.insert(0, "tools"); from siteconf import get, host
# Settings > Protected hosts can enroll any agent host; the database decides which, and the gate asks it before every repair.
repair_default = get("ssh.native_repair_default", {})
if repair_default:
    repair_default = {**repair_default, "hosts": sorted({*repair_default.get("hosts", []), *get("ssh.agent_hosts", [])})}
print(json.dumps({"networks": get("site.networks", []), "domains": get("site.domains", [])[:1],
                  "root_hosts": sorted(get("ssh.root_hosts", {})), "protected_hosts": get("ssh.protected_hosts", []),
                  "scout_jumphost": host("jumphost.ssh"), "scout_router": get("network.router", ""),
                  "scout_overlay": get("network.scout_overlay", None),
                  "native_repair_targets": get("ssh.native_repair_targets", {}),
                  "cve_mitigation_hosts": get("ssh.cve_mitigation_hosts", {}),
                  "native_repair_default": repair_default,
                  "repair_draft_hosts": get("ssh.repair_draft_hosts", []),
                  "unprotected_names": get("ssh.unprotected_names", []),
                  "native_repair_claim_url": get("ssh.native_repair_claim_url", ""),
                  "native_repair_known_hosts": get("ssh.native_repair_known_hosts", "")}))')
          ssh "$JUMP" "mkdir -p /usr/local/lib/agents-cmdb && cat > /etc/syndex-ssh-gate.json && chmod 644 /etc/syndex-ssh-gate.json" <<< "$gate_conf"
          scp -q hub/ssh_guard.py hub/repair_templates.py hub/scout_watch.py tools/ssh_gate.py "$JUMP:/usr/local/lib/agents-cmdb/"
          ssh "$JUMP" 'cd /usr/local/lib/agents-cmdb && chmod 644 ssh_guard.py repair_templates.py scout_watch.py ssh_gate.py && runuser -u agent -- python3 ssh_gate.py --selftest'
          ssh $HUB "mkdir -p $DIR/data/ssh && chmod 700 $DIR/data/ssh && cd $DIR/data/ssh && { test -f gate_key || ssh-keygen -q -t ed25519 -N '' -C syndex-hub-gate -f gate_key; } && ssh-keyscan -q -t ed25519 ${JUMP#*@} > known_hosts.new && test -s known_hosts.new && mv known_hosts.new known_hosts"
          pub=$(ssh $HUB "cat $DIR/data/ssh/gate_key.pub")
          line="restrict,from=\"${HUB#*@}\",command=\"/usr/bin/python3 /usr/local/lib/agents-cmdb/ssh_gate.py\" $pub"
          ssh "$JUMP" "f=/home/agent/.ssh/authorized_keys; cp -a \$f \$f.bak-gate-\$(date +%Y%m%d%H%M); grep -v 'syndex-hub-gate\$' \$f > \$f.new; echo '$line' >> \$f.new; chown agent:agent \$f.new; chmod 600 \$f.new; mv \$f.new \$f"
          echo "gate deployed; hub .env: SYNDEX_SSH_GATE=agent@${JUMP#*@} (then recreate the hub container)";;
  health) python3 tools/health.py sync;;
  *) sed -n 2,11p "$0"; exit 1;;
esac
