#!/usr/bin/env bash
# Ensure the `agent` account the homelab agents SSH in as exists on every host.
#   tools/agent_account.sh [--check|--apply] [host ...]
# --check (default): from the jumphost, as agent, run `sudo -n id -un` on each host.
# --apply: as root (current access), install sudo if missing, create agent, install the
#          (an existing /etc/sudoers.d/agent is kept as is)
#          jumphost's agent@homelab key, NOPASSWD sudoers drop-in. Idempotent.
# Hosts default to ssh.agent_hosts in the site config (tools/siteconf.py). Hosts where the agents log in
# as root (ssh.root_hosts: Home Assistant SSH add-on, router, TrueNAS whose users belong to its middleware -
# add agent in its UI) are left out of that list. The jumphost is jumphost.ssh.
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
[ -z "${SYNDEX_RENDERED:-}" ] && [ -f "$(dirname "$0")/../site/values.tsv" ] && exec python3 "$(dirname "$0")/sitevals.py" run "$0" "$@"
set -euo pipefail
cd "$(dirname "$0")/.."
eval "$(python3 tools/siteconf.py env)"
MODE=--check; [[ ${1:-} == --* ]] && { MODE=$1; shift; }
HOSTS=${*:-$AGENT_HOSTS}
HOSTS=$(echo $HOSTS)
O="-o BatchMode=yes -o ConnectTimeout=6 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

# Runs on each target as root. $1 = agent@homelab public key.
SETUP='set -e
KEY="$1"
if ! command -v sudo >/dev/null; then
  command -v apt-get >/dev/null || { echo "no sudo, no apt"; exit 1; }
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo >/dev/null
fi
id agent >/dev/null 2>&1 || useradd -m -s /bin/bash -c "AI Agent for troubleshooting" agent
H=$(getent passwd agent | cut -d: -f6)
install -d -m 700 -o agent -g agent "$H/.ssh"
touch "$H/.ssh/authorized_keys"
grep -qF "$KEY" "$H/.ssh/authorized_keys" || echo "$KEY" >> "$H/.ssh/authorized_keys"
chown agent:agent "$H/.ssh/authorized_keys"; chmod 600 "$H/.ssh/authorized_keys"
# sudo refuses config not owned by root (seen on LXCs restored with shifted uids).
for f in /etc/sudo.conf /etc/sudoers /etc/sudoers.d /etc/sudoers.d/*; do
  [ -e "$f" ] && [ "$(stat -c %u "$f")" != 0 ] && chown root:root "$f" && echo "fixed owner $f" >&2
done
# An existing drop-in is kept: some hosts (authentik) deliberately get a narrower allowlist.
if [ -e /etc/sudoers.d/agent ]; then S="kept existing sudoers"; else
  T=$(mktemp); echo "agent ALL=(ALL) NOPASSWD: ALL" > "$T"
  visudo -cqf "$T" && install -m 440 -o root -g root "$T" /etc/sudoers.d/agent; rm -f "$T"; S="sudoers added"
fi
echo "applied: $S"'

if [[ $MODE == --apply ]]; then
  B=$(printf '%s\n' "$SETUP" | base64 -w0)
  ssh $JUMP "KEY=\$(cat /root/.ssh/agent_key.pub); for h in $HOSTS; do r=\$(timeout 90 ssh $O root@\$h \"echo $B | base64 -d > /tmp/.agent_setup; sh /tmp/.agent_setup '\$KEY'; rc=\\\$?; rm -f /tmp/.agent_setup; exit \\\$rc\" 2>&1 | tail -1); echo \"\$h \$r\"; done"
else
  ssh $JUMP "for h in $HOSTS; do (r=\$(sudo -u agent timeout 15 ssh $O -i /home/agent/.ssh/agent_key agent@\$h 'echo \$(id -un) \$(sudo -n id -un 2>&1)' 2>&1 | tail -1); echo \"\$h \$r\") & done; wait" | sort -V
fi
