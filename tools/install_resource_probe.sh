#!/usr/bin/env bash
# Install locally as root, or send only the probe files to a target over SSH.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  echo "Usage: $0 [--config FILE] [--ssh [--jump USER@HOST] USER@HOST]" >&2
  exit 2
}

config=
if [ "${1:-}" = --config ]; then
  [ "$#" -ge 2 ] || usage
  config=$2
  [ -s "$config" ] || { echo "Agent config is missing or empty." >&2; exit 1; }
  shift 2
fi

if [ "${1:-}" = --ssh ]; then
  shift
  ssh_options=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8)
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
  tar -cf - "${files[@]}" |
    ssh "${ssh_options[@]}" -- "$1" 'set -eu
      staging=$(mktemp -d)
      trap '\''rm -rf -- "$staging"'\'' EXIT
      tar -xf - -C "$staging"
      if [ -f "$staging/agent.json" ]; then
        bash "$staging/tools/install_resource_probe.sh" --config "$staging/agent.json"
      else
        bash "$staging/tools/install_resource_probe.sh"
      fi'
  exit
fi
[ "$#" -eq 0 ] || usage
if [ "$(id -u)" -ne 0 ] || [ ! -d /run/systemd/system ]; then
  echo "Run the installer as root on a running systemd host." >&2
  exit 1
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' ||
  { echo "Python 3.9 or later is required." >&2; exit 1; }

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
