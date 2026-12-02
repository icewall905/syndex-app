#!/usr/bin/env bash
# Install or check the Syndex read-only probe (tools/ro/syndex-ro) on hosts.
#   tools/ro_probe.sh --check HOST [HOST..]    print installed protocol version per host
#   tools/ro_probe.sh --apply HOST [HOST..]    install/upgrade: user syndexro, sudoers entry, forced-command key
# The key (worker host:/etc/agents-cmdb/ro_key) may only run syndex-ro, only from the worker host (worker.ssh in the site config).
# syndex-ro itself reads container/unit state and nothing else; see the script.
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
[ -z "${SYNDEX_RENDERED:-}" ] && [ -f "$(dirname "$0")/../site/values.tsv" ] && exec python3 "$(dirname "$0")/sitevals.py" run "$0" "$@"
set -euo pipefail
cd "$(dirname "$0")/.."
WORKER=$(python3 tools/siteconf.py get worker.ssh); WORKER_ADDR=${WORKER##*@}
mode=${1:-}; shift || true
[ "$mode" = --check ] || [ "$mode" = --apply ] || { sed -n 2,6p "$0"; exit 1; }
[ $# -ge 1 ] || { echo "give at least one host" >&2; exit 1; }
PUB=$(ssh -o BatchMode=yes "$WORKER" cat /etc/agents-cmdb/ro_key.pub | awk '{print $1" "$2" syndex-health"}')
for h in "$@"; do
  if [ "$mode" = --check ]; then
    v=$(ssh -o BatchMode=yes -o ConnectTimeout=6 root@"$h" '[ -x /usr/local/sbin/syndex-ro ] && { /usr/local/sbin/syndex-ro version 2>/dev/null || echo 1; } || echo none' 2>&1) || v="unreachable"
    echo "$h: $v"; continue
  fi
  scp -q -o BatchMode=yes tools/ro/syndex-ro root@"$h":/usr/local/sbin/syndex-ro.new
  ssh -o BatchMode=yes root@"$h" PUB="'$PUB'" FROM="'$WORKER_ADDR'" sh -s <<'EOF'
set -e
install -m 755 -o root -g root /usr/local/sbin/syndex-ro.new /usr/local/sbin/syndex-ro && rm -f /usr/local/sbin/syndex-ro.new
id syndexro >/dev/null 2>&1 || useradd --system --home-dir /var/lib/syndexro --create-home --shell /bin/sh --comment "Syndex read-only probe" syndexro
command -v sudo >/dev/null || { echo "sudo missing: install it first" >&2; exit 1; }
echo 'syndexro ALL=(root) NOPASSWD: /usr/local/sbin/syndex-ro' > /etc/sudoers.d/syndex-ro.tmp
visudo -cf /etc/sudoers.d/syndex-ro.tmp >/dev/null && mv /etc/sudoers.d/syndex-ro.tmp /etc/sudoers.d/syndex-ro && chmod 440 /etc/sudoers.d/syndex-ro
install -d -m 700 -o syndexro -g syndexro /var/lib/syndexro/.ssh
printf 'restrict,from="%s",command="sudo -n /usr/local/sbin/syndex-ro \\"${SSH_ORIGINAL_COMMAND:-help}\\"" %s\n' "$FROM" "$PUB" > /var/lib/syndexro/.ssh/authorized_keys
chown syndexro:syndexro /var/lib/syndexro/.ssh/authorized_keys && chmod 600 /var/lib/syndexro/.ssh/authorized_keys
echo "syndex-ro v$(/usr/local/sbin/syndex-ro version)"
EOF
done
