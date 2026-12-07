#!/usr/bin/env bash
# Install locally as root, or send only the probe files to a target over SSH.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  echo "Usage: $0 [--config FILE] [--managed install|update|both AGENT] [--ssh [--jump USER@HOST] USER@HOST]" >&2
  exit 2
}

config=
if [ "${1:-}" = --config ]; then
  [ "$#" -ge 2 ] || usage
  config=$2
  [ -s "$config" ] || { echo "Agent config is missing or empty." >&2; exit 1; }
  shift 2
fi

managed=()
self_managed=false
if [ "${1:-}" = --managed ]; then
  [ "$#" -ge 3 ] || usage
  [[ "$2" =~ ^(install|update|both)$ && "$3" =~ ^[a-z0-9][a-z0-9_.-]{0,62}$ ]] || usage
  managed=(--managed "$2" "$3")
  shift 3
  if [ "${1:-}" = --self-managed ]; then
    self_managed=true
    shift
  fi
fi

if [ "${1:-}" = --ssh ]; then
  [ "$self_managed" = false ] || usage
  shift
  ssh_options=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8)
  if [ -n "${SYNDEX_PROBE_SSH_CONFIG:-}" ]; then
    ssh_options=(-F "$SYNDEX_PROBE_SSH_CONFIG" "${ssh_options[@]}")
  fi
  if [ "${1:-}" = --jump ]; then
    [ "$#" -eq 3 ] || usage
    ssh_options+=(-J "$2")
    shift 2
  fi
  [ "$#" -eq 1 ] || usage
  files=(tools/{install_resource_probe.sh,resource_probe.py} hub/syndex_reporting.py tools/systemd/syndex-resource-probe.{service,timer})
  if [ -n "$config" ]; then
    credentials=$(mktemp -d)
    trap 'rm -rf -- "$credentials"' EXIT
    install -m 0600 "$config" "$credentials/agent.json"
    files+=(-C "$credentials" agent.json)
  fi
  # Managed arguments were restricted to a fixed mode and an ASCII client ID.
  remote='set -eu
      staging=$(mktemp -d)
      trap '\''rm -rf -- "$staging"'\'' EXIT
      tar -xf - -C "$staging"
      if [ -f "$staging/agent.json" ]; then
        set -- --config "$staging/agent.json" "$@"
      fi
      bash "$staging/tools/install_resource_probe.sh" "$@"
    '
  tar -cf - "${files[@]}" |
    ssh "${ssh_options[@]}" -- "$1" "set -- ${managed[*]}; $remote"
  exit
fi
[ "$#" -eq 0 ] || usage
if [ "$(id -u)" -ne 0 ] || [ ! -d /run/systemd/system ]; then
  echo "Run the installer as root on a running systemd host." >&2
  exit 1
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' ||
  { echo "Python 3.9 or later is required." >&2; exit 1; }

if [ "${#managed[@]}" -ne 0 ]; then
  exec 9>/run/lock/syndex-resource-probe-install.lock
  flock -w 15 9
  current=/etc/syndex-resource-probe/metrics.json
  [ ! -L "${current%/*}" ] || exit 1
  if [ "$self_managed" = false ] && { [ -e "${current%/*}/updates.json" ] || [ -L "${current%/*}/updates.json" ]; }; then
    echo "This Reporting Client uses local daily updates."
    exit 20
  fi
  installed=/usr/local/sbin/syndex-resource-probe
  timer=syndex-resource-probe.timer
  already_installed=0
  if [ -e "$installed" ] || [ -L "$installed" ]; then
    [ "${managed[1]}" != install ] || exit 20
    # A deliberately paused client should stay paused.
    systemctl is-enabled --quiet "$timer" && systemctl is-active --quiet "$timer" || exit 20
    already_installed=1
    candidate=$current
  else
    [ "${managed[1]}" != update ] || exit 20
    candidate=${config:-$current}
  fi
  if [ -e "$current" ] || [ -L "$current" ]; then
    candidate=$current
    config=
  fi
  python3 - "$candidate" "${managed[2]}" <<'PY'
import json
import os
import stat
import sys

try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as config:
        info = os.fstat(config.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError
        data = json.loads(config.read(8192))
        if data.get("agent") != sys.argv[2] or not data.get("token") or not data.get("url", "").startswith("https://"):
            raise ValueError
except (OSError, ValueError, AttributeError):
    sys.exit("Managed client enrollment is missing or belongs to a different device.")
PY
  changed_files=("$installed" /usr/local/sbin/syndex_reporting.py
                 "/etc/systemd/system/$timer" /etc/systemd/system/syndex-resource-probe.service)
  [ -z "$config" ] || changed_files+=("$current")
  backup=$(mktemp -d)
  for file in "${changed_files[@]}"; do
    if [ -L "$file" ]; then
      echo "Managed client files must not be symlinks." >&2
      exit 1
    fi
    if [ -e "$file" ]; then
      mkdir -p -- "$(dirname "$backup$file")"
      cp -a -- "$file" "$backup$file"
    fi
  done
  restore() {
    result=$?
    if [ "$result" -ne 0 ]; then
      systemctl stop "$timer" >/dev/null 2>&1 || true
      if [ "$already_installed" -eq 0 ]; then systemctl disable "$timer" >/dev/null 2>&1 || true; fi
      for file in "${changed_files[@]}"; do
        if [ -f "$backup$file" ]; then cp -a "$backup$file" "$file"; else rm -f "$file"; fi
      done
      systemctl daemon-reload || true
      if [ "$already_installed" -eq 1 ]; then systemctl start "$timer" || true; fi
    fi
    rm -rf -- "$backup"
    return "$result"
  }
  trap restore EXIT
  trap 'exit 1' HUP INT TERM
  if [ "$already_installed" -eq 1 ]; then systemctl stop "$timer" syndex-resource-probe.service; fi
fi

install -m 0755 tools/resource_probe.py /usr/local/sbin/syndex-resource-probe
install -m 0644 hub/syndex_reporting.py /usr/local/sbin/syndex_reporting.py
if [ -n "$config" ]; then
  install -d -m 0700 /etc/syndex-resource-probe
  install -m 0600 "$config" /etc/syndex-resource-probe/metrics.json
fi
install -m 0644 tools/systemd/syndex-resource-probe.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl start syndex-resource-probe.service
systemctl enable --now syndex-resource-probe.timer
systemctl is-active syndex-resource-probe.timer
