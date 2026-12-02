#!/bin/sh
# worker service (deploy/docker-compose.yml): the agents-cmdb-*.timer schedule of tools/systemd/ as one loop.
apk add --no-cache openssh-client >/dev/null
T=/opt/syndex/tools
run() { python3 -B "$T/$@" || echo "worker: $* failed" >&2; }
[ -f /etc/agents-cmdb/ro_key ] || echo "worker: no /etc/agents-cmdb/ro_key, container/systemd checks will fail (deploy/README.md)" >&2
tick=0; swept=; patched=
sleep 30
while :; do
  [ $((tick % 2)) -eq 0 ] && run cmdb_worker.py health                       # agents-cmdb-health: every 2 min
  [ $((tick % 5)) -eq 0 ] && run cmdb_worker.py discover --drain 5           # agents-cmdb-discover: every 5 min
  day=$(date +%F)
  if [ "1$(date +%H%M)" -ge 10420 ] && [ "$swept" != "$day" ]; then           # agents-cmdb-sweep: daily 04:20
    run cmdb_worker.py discover --sweep; swept=$day; fi
  if [ "${WORKER_PATCH:-0}" = 1 ] && [ "$(date +%u)" = 7 ] && [ "1$(date +%H)" -ge 102 ] && [ "$patched" != "$day" ]; then
    run patch_agent.py --apply; patched=$day; fi                             # agents-cmdb-patch: Sunday 02:00, opt-in
  tick=$((tick + 1)); sleep 60
done
