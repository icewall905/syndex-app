#!/usr/bin/env bash
# Copy health check edits made in the app (CMDB > Health > Edit, table lab_health_edited) into the private site repo:
# tools/health.py edits --write, validate, commit, push, sync. Runs on the worker host (agents-cmdb-autosave.timer)
# from its own checkout: $SYNDEX_AUTOSAVE_DIR = a clone of this repo (read-only deploy key) with the site repo cloned
# into site/ (write deploy key); each clone has its key in core.sshCommand. Setup: docs/OPERATIONS.md "Health check autosave".
set -euo pipefail
REPO=${SYNDEX_AUTOSAVE_DIR:-/var/lib/syndex-autosave/syndex}
if [ ! -d "$REPO/site/.git" ]; then
  echo "autosave not set up ($REPO/site missing); see docs/OPERATIONS.md"; exit 0
fi
cd "$REPO"
# cheap check first: nothing edited in the app -> no git traffic
if python3 tools/health.py edits | grep -q '^no checks edited in the app'; then exit 0; fi
git pull -q --ff-only
git -C site pull -q --ff-only
written=$(python3 tools/health.py edits --write)
printf '%s\n' "$written"
sync_args=()
while IFS= read -r id; do
  sync_args+=(--only "$id")
done < <(sed -n 's/^  wrote //p' <<< "$written")
if [ "${#sync_args[@]}" -eq 0 ]; then exit 0; fi
if git -C site diff --quiet; then
  echo "the app edits are already in the files; sync clears them"
else
  if ! python3 tools/health.py validate; then
    git -C site checkout -q -- .
    echo "app edits do not validate as files; left in the app (fix with Edit or Revert to file)" >&2; exit 1
  fi
  changed=$(git -C site diff --name-only | sed 's#.*/##' | tr '\n' ' ')
  git -C site commit -q -am "health: app edits copied in (${changed% })" -m "tools/health_autosave.sh on $(hostname)"
  if ! git -C site push -q; then
    git -C site reset -q --hard '@{upstream}'
    echo "push failed (someone pushed first?); retrying next run" >&2; exit 1
  fi
fi
python3 tools/health.py sync "${sync_args[@]}"
