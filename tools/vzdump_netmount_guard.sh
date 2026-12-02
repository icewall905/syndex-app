#!/bin/bash
# vzdump hook (job option `script`): skip a container whose network mounts do not answer.
# Installed on the Proxmox node as /usr/local/bin/vzdump-netmount-guard.
#
# Snapshot mode freezes the container and runs syncfs on every mount in its namespace, NFS and CIFS
# included. When the NFS server does not answer, the freeze/sync never finishes, the thaw call to the
# LXC monitor hangs and vzdump has no per-guest timeout, so the whole job stalls and every later guest
# misses its backup (seen: a backup job stuck for hours on one container while its NFS server was down).
# This hook runs at backup-start, before the freeze. A non-zero exit fails only this guest; vzdump
# logs the error and moves on to the next one.
set -u
phase=${1:-} vmid=${3:-}
[ "$phase" = backup-start ] && [ "${VMTYPE:-}" = lxc ] || exit 0

pid=$(lxc-info -n "$vmid" -p -H 2>/dev/null) || exit 0
[ -n "$pid" ] && [ -r "/proc/$pid/mounts" ] || exit 0

failed=()
while read -r src dir fstype _; do
  case "$fstype" in nfs|nfs4|cifs|smb3) ;; *) continue ;; esac
  dir=$(printf '%b' "$dir")   # /proc/mounts escapes spaces as \040
  # Probe in the background: a stat stuck in an unkillable NFS wait must not stall the hook as well.
  timeout -s KILL 15 stat -f -- "/proc/$pid/root$dir" >/dev/null 2>&1 &
  probe=$!
  ok=0
  for _ in $(seq 40); do
    if ! kill -0 "$probe" 2>/dev/null; then wait "$probe" && ok=1; break; fi
    sleep 0.5
  done
  [ "$ok" = 1 ] || failed+=("$dir ($src)")
done < "/proc/$pid/mounts"

if [ ${#failed[@]} -gt 0 ]; then
  echo "netmount-guard: CT $vmid network mount(s) not answering, skipping this guest so the job continues: ${failed[*]}" >&2
  exit 1
fi
exit 0
