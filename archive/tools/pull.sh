#!/usr/bin/env bash
# Refresh site/n8n/live/ (private site repo) from the running n8n and diff hub/ + sql/ against what is deployed.
# Bearer tokens are masked as <redacted>; push_workflow.py refuses such a file.
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
[ -z "${SYNDEX_RENDERED:-}" ] && [ -f "$(dirname "$0")/../../site/values.tsv" ] && exec python3 "$(dirname "$0")/../../tools/sitevals.py" run "$0" "$@"
set -euo pipefail
cd "$(dirname "$0")/../.."
eval "$(python3 tools/siteconf.py env)"
N8N_URL=$(python3 tools/siteconf.py get n8n.url)
K=$(cat ~/.n8n-api-key)
scratch=$(mktemp)
trap 'rm -f "$scratch"' EXIT
for n in $(python3 -c 'import sys;sys.path.insert(0,"archive/n8n");import n8nids;w=n8nids.load_ids()["workflows"];print(" ".join(f"{k}:{w[k]}" for k in n8nids.WORKFLOWS if k in w))'); do
  name=${n%%:*}; id=${n##*:}
  curl -sf -H "X-N8N-API-KEY: $K" "$N8N_URL/api/v1/workflows/$id" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(json.dumps({k:d.get(k) for k in ("id","name","active","nodes","connections","settings","staticData")},indent=2,ensure_ascii=False))' | sed -E 's/Bearer (syt_|sk-)[A-Za-z0-9_.-]+/Bearer <redacted>/g' > "$scratch"
  mkdir -p site/n8n/live; cp "$scratch" "site/n8n/live/$name.json"
  echo "pulled $name"
done
echo "--- deployed vs local (lines differing = drift)"
ssh $HUB "cd $DIR && md5sum server.py static/*.* static/wazuh/* src/*.sql" | while read sum f; do
  case $f in static/*|server.py) l=hub/$f;; src/*) l=sql/${f#src/};; esac
  [ -f "$l" ] && [ "$(md5sum < "$l" | cut -d' ' -f1)" != "$sum" ] && echo "DIFF $l" || true
done
ssh $WORKER 'cd /usr/local/lib/agents-cmdb && md5sum *.py' | while read sum f; do
  [ -f "tools/$f" ] && [ "$(md5sum < "tools/$f" | cut -d' ' -f1)" != "$sum" ] && echo "DIFF tools/$f (worker host)" || true
done; echo done
