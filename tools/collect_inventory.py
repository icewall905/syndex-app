#!/usr/bin/env python3
"""Collect CMDB evidence over the existing SSH jumphost using explicit target IPs."""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])

import argparse
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from siteconf import get  # noqa: E402


SERVICE_COMMAND = r"""
if command -v docker >/dev/null 2>&1; then
  if rows=$(timeout 8 docker ps -a --format '{{.Names}}\t{{.State}}\t{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.compose.service"}}\t{{.Ports}}\t{{.Image}}\t{{.Status}}' 2>/dev/null); then
    printf 'A\tdocker\tok\n'
    if [ -n "$rows" ]; then printf '%s\n' "$rows" | sed 's/^/S\tdocker\t/'; fi
  else printf 'A\tdocker\tunavailable\n'; fi
else printf 'A\tdocker\tnot-installed\n'; fi
if command -v podman >/dev/null 2>&1; then
  if rows=$(timeout 8 podman ps -a --format '{{.Names}}\t{{.State}}\t{{.Image}}\t{{.Ports}}' 2>/dev/null); then
    printf 'A\tpodman\tok\n'
    if [ -n "$rows" ]; then printf '%s\n' "$rows" | sed 's/^/S\tpodman\t/'; fi
  else printf 'A\tpodman\tunavailable\n'; fi
else printf 'A\tpodman\tnot-installed\n'; fi
if command -v systemctl >/dev/null 2>&1; then
  if rows=$(timeout 6 systemctl list-units --state=running,failed --type=service --no-legend --plain --full --no-pager 2>/dev/null); then
    printf 'A\tsystemd\tok\n'
    printf '%s\n' "$rows" | awk 'NF >= 4 {printf "S\tsystemd\t%s\t%s\n",$1,$4}'
    # routable TCP listeners per unit (pid -> cgroup); docker.service/containerd own docker-proxy, containers report their own ports
    timeout 6 ss -Hltnp 2>/dev/null | while read -r _ _ _ local _ proc; do
      case "${local%:*}" in 127.*|"[::1]"|"::1"|"[::ffff:127."*) continue;; esac
      pid=$(printf '%s' "$proc" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
      [ -n "$pid" ] || continue
      unit=$(sed -n 's#.*/\([^/]*\.service\)$#\1#p' "/proc/$pid/cgroup" 2>/dev/null | head -1)
      case "$unit" in ""|docker.service|containerd.service) continue;; esac
      printf 'L\tsystemd\t%s\t%s\n' "$unit" "${local##*:}"
    done | sort -u
  else printf 'A\tsystemd\tunavailable\n'; fi
else printf 'A\tsystemd\tnot-installed\n'; fi
"""
IDENTITY_COMMAND = r"""
echo "HOSTNAME_S	$(hostname -s 2>/dev/null)"
echo "HOSTNAME_F	$(hostname -f 2>/dev/null)"
echo "OS_PRETTY	$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"
echo "OS_ID	$(. /etc/os-release 2>/dev/null; echo "$ID $VERSION_ID")"
echo "KERNEL	$(uname -sr)"
echo "ARCH	$(uname -m)"
echo "MACHINE_ID	$(cat /etc/machine-id 2>/dev/null)"
echo "BOOT	$(uptime -s 2>/dev/null)"
echo "VIRT	$(systemd-detect-virt 2>/dev/null | head -1)"
echo "PVE	$(command -v pvesh >/dev/null 2>&1 && echo yes || echo no)"
echo "DOCKER	$(command -v docker >/dev/null 2>&1 && echo yes || echo no)"
echo "PODMAN	$(command -v podman >/dev/null 2>&1 && echo yes || echo no)"
echo "ADDR_BEGIN"
ip -4 -o addr show 2>/dev/null | awk '{print $2"\t"$4}'
echo "ADDR_END"
echo "DEFAULT_BEGIN"
ip route show default 2>/dev/null | head -3
echo "DEFAULT_END"
echo "LISTEN_BEGIN"
ss -ltn 2>/dev/null | awk 'NR>1 {print $4}' | sed 's/.*://' | sort -n -u | tr '\n' ','
echo
echo "LISTEN_END"
"""
UNITS_COMMAND = r"""
if command -v systemctl >/dev/null 2>&1; then
  printf 'A\tunits\tok\n'
  for kind in service timer socket; do
    timeout 15 systemctl list-unit-files --type=$kind --no-legend --no-pager 2>/dev/null |
      awk -v k=$kind 'NF >= 2 {printf "F\t%s\t%s\t%s\n", k, $1, $2}'
  done
  timeout 15 systemctl list-units --type=service,timer,socket --all --no-legend --plain --full --no-pager 2>/dev/null |
    awk 'NF >= 4 {u=$1; sub(/^.*\./, "", u); printf "U\t%s\t%s\t%s\t%s\n", u, $1, $3, $4}'
else printf 'A\tunits\tnot-installed\n'; fi
"""
GUESTNET_COMMAND = r"""
if command -v pct >/dev/null 2>&1; then
  for id in $(pct list 2>/dev/null | awk 'NR>1 {print $1}'); do
    cfg=$(pct config "$id" 2>/dev/null | grep -E '^(net[0-9]+|hostname|nameserver):' | tr '\n' '|')
    echo "LXC	$id	$cfg"
  done
fi
if command -v qm >/dev/null 2>&1; then
  for id in $(qm list 2>/dev/null | awk 'NR>1 {print $1}'); do
    cfg=$(qm config "$id" 2>/dev/null | grep -E '^(net[0-9]+|ipconfig[0-9]+|name):' | tr '\n' '|')
    echo "QEMU	$id	$cfg"
  done
fi
"""
# Read-only patch state: pending apt updates (simulated, current package lists), reboot flag, running vs newest kernel.
# Does not run apt-get update; LISTS is the age of the package lists so stale data can be told apart.
PATCH_COMMAND = r"""
export LC_ALL=C
echo "VIRT	$(systemd-detect-virt 2>/dev/null | head -1)"
echo "OS	$(. /etc/os-release 2>/dev/null; echo "$ID $VERSION_ID")"
echo "KRUN	$(uname -r)"
echo "KINST	$(ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's#^/boot/vmlinuz-##' | sort -V | tail -1)"
if [ -e /var/run/reboot-required ]; then echo "REBOOT	yes	$(stat -c %Y /var/run/reboot-required)"; else echo "REBOOT	no"; fi
[ -r /var/run/reboot-required.pkgs ] && echo "RPKGS	$(sort -u /var/run/reboot-required.pkgs | head -40 | tr '\n' ' ')"
echo "BOOT	$(date -d "$(uptime -s 2>/dev/null)" +%s 2>/dev/null)"
if command -v apt-get >/dev/null 2>&1; then
  echo "PM	apt"
  echo "LISTS	$(stat -c %Y /var/lib/apt/lists/*Release 2>/dev/null | awk -v now="$(date +%s)" '$1 <= now' | sort -n | tail -1)"
  echo "UU	$(dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'ok installed' && echo yes || echo no)"
  dpkg-query -W -f='${db:Status-Status}\t${Package}\t${Version}\t${Maintainer}\n' 2>/dev/null |
    awk -F'\t' '$1 == "installed" && tolower($4) ~ /@proxmox[.]com>/ {print "V\t" $2 "\t" $3}' | head -400
  out=$(timeout 120 apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>&1); rc=$?
  echo "APT	$rc"
  printf '%s\n' "$out" | sed -n 's/^Inst /I	/p; s/^Remv /R	/p' | head -400
  [ $rc -eq 0 ] || printf '%s\n' "$out" | grep -E '^(E|W):' | head -3 | sed 's/^/X	/'
else
  echo "PM	$(command -v apk >/dev/null && echo apk || command -v dnf >/dev/null && echo dnf || echo none)"
fi
"""
KERNEL_PKG = re.compile(r"^(linux-(image|modules|headers|generic|virtual|signed|kernel)|proxmox-kernel|pve-kernel|pve-headers|proxmox-headers)")
INST = re.compile(r"^(\S+) (?:\[(\S+)\] )?\((\S+) (.*) \[[^\]]+\]\)")
PROXMOX_COMMAND = (
    "hostname -s && pvesh get /cluster/resources --type vm --output-format json"
    " && pvesh get /cluster/status --output-format json"
)
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "-o", "StrictHostKeyChecking=yes"]
DEFAULT_IDENTITIES = ("/root/.ssh/agent_key", "/root/.ssh/id_rsa")
SERVICE_NAME = re.compile(r"[A-Za-z0-9_.:@\-]{1,240}")
SERVICE_STATE = re.compile(r"[a-z-]{1,30}")


def remote(jump, host, command, user="root", sudo=False, identities=DEFAULT_IDENTITIES, timeout=25):
    """Run one read-only command on a target, as root or through the enrolled agent account.

    `jump` is the SSH destination of the jumphost; an empty value collects directly when the
    local account already holds the enrolled key. `sudo` wraps the command in `sudo -n` so the
    approved collectors can read Docker and systemd state as the restricted agent login.
    """
    if sudo:
        command = "sudo -n -H sh -c " + shlex.quote(command)
    keys = [option for identity in identities for option in ("-i", identity)]
    target = SSH + ["-o", "IdentitiesOnly=yes", *keys, f"{user}@{host}", command]
    outer = SSH + ["--", jump, shlex.join(target)] if jump else target
    result = subprocess.run(outer, capture_output=True, text=True, timeout=timeout)
    return result.stdout if result.returncode == 0 else None


def services(jump, host, **access):
    evidence = {"host": host, "ok": False, "services": [], "checks": {}}
    try:
        output = remote(jump, host, SERVICE_COMMAND, **access)
    except subprocess.TimeoutExpired:
        return evidence
    listens = {}
    for line in (output or "").splitlines():
        fields = line.split("\t")
        if len(fields) < 3 or fields[1] not in {"docker", "systemd"}:
            continue
        if len(fields) == 4 and fields[0] == "L":
            if SERVICE_NAME.fullmatch(fields[2]) and fields[3].isdigit():
                listens.setdefault(fields[2], set()).add(int(fields[3]))
        elif len(fields) == 3 and fields[0] == "A":
            evidence["checks"][fields[1]] = fields[2]
        elif len(fields) >= 4 and fields[0] == "S":
            _, kind, name, state, *metadata = fields
            if not (SERVICE_NAME.fullmatch(name) and SERVICE_STATE.fullmatch(state)):
                continue
            item = {"name": name, "kind": kind, "status": state}
            keys = ("project", "compose_service", "ports", "image", "status_text") if kind == "docker" else ("image", "ports")
            for key, value in zip(keys, metadata):
                if value:
                    item[key] = value[:300]
            evidence["services"].append(item)
    for item in evidence["services"]:   # systemd units: "tcp/8006,tcp/3128" from the listener map
        if item["kind"] == "systemd" and item["name"] in listens and not item.get("ports"):
            item["ports"] = ",".join(f"tcp/{p}" for p in sorted(listens[item["name"]]))[:300]
    evidence["ok"] = "ok" in evidence["checks"].values()
    return evidence


def patch_state(jump, host, **access):
    """Pending updates (security vs other), reboot flag, running vs installed kernel. Read-only (apt-get -s)."""
    evidence = {"host": host, "ok": False}
    try:
        access.setdefault("timeout", 180)
        output = remote(jump, host, PATCH_COMMAND, **access)
        if output is None and "user" not in access:   # root login refused: try the enrolled agent account
            output = remote(jump, host, PATCH_COMMAND, **access, user="agent", sudo=True)
    except subprocess.TimeoutExpired:
        evidence["error"] = "timed out"
        return evidence
    if output is None:
        evidence["error"] = "ssh failed"
        return evidence
    facts, security, other, removals, errors, vendor = {}, [], [], [], [], {}
    for line in output.splitlines():
        key, _, value = line.partition("\t")
        if key == "I":
            m = INST.match(value)
            if not m:
                continue
            name, old, new, origins = m.groups()
            item = {"name": name[:120], "from": (old or "")[:80], "to": new[:80]}
            if KERNEL_PKG.match(name):
                item["kernel"] = True
            (security if re.search(r"-security|Security", origins) else other).append(item)
        elif key == "V":   # packages built by Proxmox: Debian's tracker, and so Wazuh, does not cover them
            name, _, version = value.partition("\t")
            vendor[name[:120]] = version[:80]
        elif key == "R":
            removals.append(value.split(" ")[0][:120])
        elif key == "X":
            errors.append(value[:200])
        elif key:
            facts[key] = value
    pm = facts.get("PM", "none")
    krun, kinst = facts.get("KRUN", ""), facts.get("KINST", "")
    reboot = facts.get("REBOOT", "no").split("\t")
    num = lambda v: int(v) if (v or "").isdigit() else None
    evidence.update({
        "ok": bool(facts.get("KRUN")), "virt": facts.get("VIRT", "")[:20], "os": facts.get("OS", "")[:60], "pkg_manager": pm,
        "kernel_running": krun[:80], "kernel_installed": kinst[:80] or None,
        "kernel_pending": bool(kinst) and kinst != krun and facts.get("VIRT") not in ("lxc", "lxc-libvirt", "openvz"),   # containers share the node's kernel
        "reboot_required": reboot[0] == "yes", "reboot_flag_at": num(reboot[1]) if len(reboot) > 1 else None,
        "reboot_pkgs": facts.get("RPKGS", "").split()[:40], "boot_at": num(facts.get("BOOT")),
        "lists_at": num(facts.get("LISTS")), "unattended": facts.get("UU") == "yes",
        "security": security, "other": other, "removals": removals[:40],
        "vendor_packages": vendor,
        "error": ("apt-get -s exit " + facts["APT"] + ": " + "; ".join(errors))[:300] if pm == "apt" and facts.get("APT", "0") != "0" else None,
    })
    return evidence


def proxmox(jump, host, **access):
    try:
        output = remote(jump, host, PROXMOX_COMMAND, **access)
        if output is None:
            return host, None
        node, guests, status = output.splitlines()
        cluster = json.loads(status)
        name = next((item["name"] for item in cluster if item.get("type") == "cluster"), None)
        members = tuple(sorted(item["name"] for item in cluster if item.get("type") == "node"))
        return host, (node, (name, members if name else (node,)), json.loads(guests))
    except (subprocess.TimeoutExpired, ValueError, KeyError):
        return host, None


def identity(jump, host, **access):
    """Read-only host identity: name, OS, kernel, machine-id, boot, virt, addresses, listeners."""
    evidence = {"host": host, "ok": False, "facts": {}, "addresses": [], "default": [], "listen": []}
    try:
        output = remote(jump, host, IDENTITY_COMMAND, **access)
    except subprocess.TimeoutExpired:
        return evidence
    section = None
    for line in (output or "").splitlines():
        if line.strip() in ("ADDR_BEGIN", "DEFAULT_BEGIN", "LISTEN_BEGIN"):
            section = line.strip()
            continue
        if line.strip() in ("ADDR_END", "DEFAULT_END", "LISTEN_END"):
            section = None
            continue
        if section == "ADDR_BEGIN" and "\t" in line:
            iface, cidr = line.split("\t", 1)
            evidence["addresses"].append({"iface": iface, "cidr": cidr})
        elif section == "DEFAULT_BEGIN" and line.strip():
            evidence["default"].append(line.strip()[:160])
        elif section == "LISTEN_BEGIN":
            evidence["listen"] = [int(port) for port in line.strip().split(",") if port.isdigit()]
        elif "\t" in line:
            key, value = line.split("\t", 1)
            evidence["facts"][key] = value.strip()[:200]
    evidence["ok"] = bool(evidence["facts"].get("HOSTNAME_S"))
    return evidence


def units(jump, host, **access):
    """Read-only systemd inventory: unit files with enablement plus every unit's active state."""
    evidence = {"host": host, "ok": False, "unit_files": {}, "units": []}
    try:
        access.setdefault("timeout", 90)
        output = remote(jump, host, UNITS_COMMAND, **access)
    except subprocess.TimeoutExpired:
        return evidence
    for line in (output or "").splitlines():
        fields = line.split("\t")
        if len(fields) == 3 and fields[0] == "A":
            evidence["ok"] = fields[2] == "ok"
            continue
        if len(fields) == 4 and fields[0] == "F":
            _, kind, name, enablement = fields
            if SERVICE_NAME.fullmatch(name) and SERVICE_STATE.fullmatch(enablement):
                evidence["unit_files"][name] = enablement
        elif len(fields) == 5 and fields[0] == "U":
            _, kind, name, active, sub = fields
            if SERVICE_NAME.fullmatch(name) and SERVICE_STATE.fullmatch(active):
                evidence["units"].append({"name": name, "kind": kind, "active": active, "sub": sub[:30]})
    return evidence


def guestnet(jump, host, **access):
    """Read-only Proxmox guest networking: configured MACs, IPs and hostnames per guest."""
    evidence = {"host": host, "ok": False, "guests": []}
    try:
        access.setdefault("timeout", 180)
        output = remote(jump, host, GUESTNET_COMMAND, **access)
    except subprocess.TimeoutExpired:
        return evidence
    for line in (output or "").splitlines():
        fields = line.split("\t")
        if len(fields) < 3 or fields[0] not in ("LXC", "QEMU"):
            continue
        kind, vmid, cfg = fields[0], fields[1], fields[2]
        if not vmid.isdigit():
            continue
        item = {"kind": kind.lower(), "vmid": int(vmid), "hostname": "", "macs": [], "ips": []}
        for part in cfg.split("|"):
            part = part.strip()
            if part.startswith("hostname:"):
                item["hostname"] = part.split(":", 1)[1].strip()[:160]
            for mac in re.findall(r"(?:hwaddr|virtio)=([0-9A-Fa-f:]{17})", part):
                item["macs"].append(mac.lower())
            for addr in re.findall(r"\bip=(\d+\.\d+\.\d+\.\d+)", part):
                item["ips"].append(addr)
        evidence["guests"].append(item)
    evidence["ok"] = bool(evidence["guests"])
    return evidence


def collect_proxmox(jump, targets, pool, **access):
    nodes, guests, unavailable = {}, {}, []
    for host, result in pool.map(lambda host: proxmox(jump, host, **access), targets):
        if result is None:
            unavailable.append(host)
            continue
        node, cluster, rows = result
        nodes[(cluster, node)] = {"node": node, "ip": host}
        for guest in rows:
            if guest.get("type") in {"lxc", "qemu"} and isinstance(guest.get("vmid"), int):
                guests[(cluster, guest["vmid"])] = {
                    key: guest[key] for key in ("name", "node", "vmid", "type", "status") if key in guest
                }
    return {"nodes": list(nodes.values()), "guests": list(guests.values()), "unavailable": unavailable}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=["proxmox", "services", "identity", "units", "guestnet"])
    parser.add_argument("hosts", nargs="+", type=ipaddress.ip_address)
    parser.add_argument("--jump", default=get("jumphost.ssh"),
                        help="SSH destination of the jumphost; empty string collects directly")
    parser.add_argument("--user", default="root", help="login on the target hosts")
    parser.add_argument("--sudo", action="store_true",
                        help="run the collector through sudo -n (the enrolled agent account)")
    parser.add_argument("--identity", action="append", dest="identities",
                        help="key file offered on the jumphost; repeatable")
    args = parser.parse_args()
    access = {"user": args.user, "sudo": args.sudo}
    if args.identities:
        access["identities"] = tuple(args.identities)
    targets = [str(host) for host in dict.fromkeys(args.hosts)]
    collector = {"services": services, "identity": identity, "units": units, "guestnet": guestnet}[
        args.kind] if args.kind != "proxmox" else None
    with ThreadPoolExecutor(max_workers=6) as pool:
        if args.kind == "proxmox":
            output = collect_proxmox(args.jump, targets, pool, **access)
        else:
            output = {"hosts": list(pool.map(lambda host: collector(args.jump, host, **access), targets))}
    print(json.dumps(output, indent=2))
    if args.kind == "proxmox":
        return int(not output["nodes"])
    return int(not any(row["ok"] for row in output["hosts"]))


if __name__ == "__main__":
    raise SystemExit(main())
