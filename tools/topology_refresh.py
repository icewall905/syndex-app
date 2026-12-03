#!/usr/bin/env python3
"""Refresh the typed CMDB topology relationships from read-only sources.

Every source is independent. A failing source keeps the last verified edges and
is recorded as failed in the refresh, so the topology keeps its age instead of
being silently emptied.

Sources:
  proxmox   guest placement (hosted_on: guest -> node) and cluster membership (member_of)
  storage   guest rootfs/mount storage (uses_storage: guest -> datastore)
  identity  guest <-> server entity (resolves_to) from NIC MAC, router ARP, static IP, unique name;
            a unique guest name that matches several servers becomes state=proposed (review queue)
  runtime   containers and systemd units (runs_on) plus Compose projects (member_of)
  traefik   proxy routes (exposed_by) and upstream proxying (reachable_via)

Usage:
  python3 tools/topology_refresh.py                      # dry run: prints what would change
  python3 tools/topology_refresh.py --apply              # write edges and a refresh record
  python3 tools/topology_refresh.py --apply --sources proxmox,identity
  python3 tools/topology_refresh.py --apply --json       # machine-readable report

Proposed edges are sent once: a (child, parent, kind) already known in any state
(proposed, current, historical, or retired = rejected in review) is not proposed again,
and a proposal never displaces a current single-valued placement.
"""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_inventory  # noqa: E402
from siteconf import get  # noqa: E402

BASE = (os.environ.get("N8N_BASE") or get("n8n.url").rstrip("/") + "/webhook").rstrip("/")
JUMP = os.environ["LAB_JUMP"] if "LAB_JUMP" in os.environ else get("jumphost.ssh")
PVE_NODES = list(get("proxmox.nodes"))
TRAEFIK = [(i["address"], i["role"]) for i in get("traefik.instances")]
ROUTER = get("network.router", "")   # empty: no router ARP step
NETWORKS = tuple(map(ipaddress.ip_network, get("site.networks")))


def in_nets(value):
    """True for an address inside site.networks (network/broadcast included, as the old string-prefix test did)."""
    try:
        return any(ipaddress.ip_address(value) in n for n in NETWORKS)
    except ValueError:
        return False


_CONFIG_CACHE = {}
# LAB_JUMP="" runs direct (on the jumphost itself); LAB_SSH_KEY is the root key for PVE, router, Traefik
_HOP = ["-J", JUMP] if JUMP else []
LOCAL = ["ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "BatchMode=yes",
         "-o", "ConnectTimeout=8", "-o", "IdentitiesOnly=yes",
         "-i", os.path.expanduser(os.environ.get("LAB_SSH_KEY", "~/.ssh/id_rsa2"))] + _HOP
KEYS = LOCAL[:len(LOCAL) - len(_HOP)] + ["-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
                                         "-o", "StrictHostKeyChecking=no"] + _HOP
GUEST_CMD = r"""
for id in $(pct list 2>/dev/null | awk 'NR>1 {print $1}'); do
  pct config "$id" 2>/dev/null | grep -E '^(hostname|rootfs|mp[0-9]+|net[0-9]+|ip):' | sed "s/^/LXC\t$id\t/"
done
for id in $(qm list 2>/dev/null | awk 'NR>1 {print $1}'); do
  qm config "$id" 2>/dev/null | grep -E '^(name|ide[0-9]|sata[0-9]|scsi[0-9]|virtio[0-9]|net[0-9]+|ipconfig[0-9]+):' | sed "s/^/QEMU\t$id\t/"
done
"""
CLUSTER_CMD = "pvesh get /cluster/status --output-format json 2>/dev/null"
MAC_CMD = r"""ip -o link show 2>/dev/null | sed -n 's/^[0-9]*: \([^:@ ]*\)[@:].*link\/ether \([0-9a-f:]\{17\}\).*/\1 \2/p'"""
ROUTER_SCRIPT = """ifconfig -a | sed -n 's/.*ether \\([0-9a-f:]*\\).*/MAC \\1/p'
arp -an | sed -n 's/.*(\\([0-9.]*\\)) at \\([0-9a-f:]*\\).*/ARP \\1 \\2/p'"""


def token():
    path = Path(__file__).resolve().parents[1] / ".secrets/lab_token"
    return os.environ.get("LAB_TOKEN") or path.read_text().strip()


def call(endpoint, path, body=None):
    url = f"{BASE}/{endpoint}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"X-Lab-Token": token(), "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as response:
        return json.loads(response.read().decode())


def view(name, slug=""):
    return call("labagent-view", "?" + urllib.parse.urlencode({"view": name, "slug": slug}))


def action(body):
    return call("labagent-action", "", {**body, "actor": "refresh"})


# ---------------------------------------------------------------- access helpers
def run_ssh(base, host, user, command, timeout=90, stdin=None):
    try:
        done = subprocess.run(base + [f"{user}@{host}", command], capture_output=True, text=True,
                              timeout=timeout, input=stdin)
        return done.stdout if done.returncode == 0 else None
    except subprocess.TimeoutExpired:
        return None


def remote(host, command, timeout=90, prefer_root=False):
    if prefer_root:
        out = run_ssh(LOCAL, host, "root", command, timeout) or run_ssh(KEYS, host, "root", command, timeout)
        if out:
            return out
        return collect_inventory.remote(JUMP, host, command, user="agent", sudo=True, timeout=timeout)
    out = collect_inventory.remote(JUMP, host, command, user="agent", sudo=True, timeout=timeout)
    if out:
        return out
    out = run_ssh(LOCAL, host, "root", command, timeout)
    if out:
        return out
    return run_ssh(KEYS, host, "root", command, timeout)


def lb_servers(name, svc_map, depth=0):
    """backend servers of a Traefik service; failover / weighted / mirroring services are followed to their
    loadBalancer children (primary first), so a route with a failover chain still maps to a backend"""
    svc = svc_map.get(name) or {}
    if svc.get("loadBalancer"):
        return svc["loadBalancer"].get("servers") or []
    out = []
    if depth < 8:
        fo = svc.get("failover") or {}
        children = [fo.get("service"), fo.get("fallback")] + [w.get("name") for w in (svc.get("weighted") or {}).get("services") or []] \
            + [(svc.get("mirroring") or {}).get("service")]
        for child in children:
            if child:
                out += [row for row in lb_servers(child.split("@")[0], svc_map, depth + 1) if row not in out]
    return out


def router_state():
    """ARP table from the router (network.router); its shell is tcsh, so the script goes in over sh -s."""
    if not ROUTER:
        return {}
    out = run_ssh(LOCAL, ROUTER, "root", "sh -s", stdin=ROUTER_SCRIPT)
    arp = {}
    for line in (out or "").splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == "ARP":
            arp[fields[2].lower()] = fields[1]
    return arp


def traefik_api(address):
    def curl(path):
        out = remote(address, f"curl -sS --max-time 10 http://127.0.0.1:8080/api/http/{path}?per_page=1000", timeout=40)
        try:
            return json.loads(out) if out else None
        except ValueError:
            return None
    return curl("routers") or [], curl("services") or []


# ---------------------------------------------------------------- collectors
_CONFIG_CACHE = {}


def collect_proxmox(snapshot=None):
    """hosted_on, member_of cluster, uses_storage. Returns (by_source, gaps, detail, ok)."""
    by_source = defaultdict(list)
    nodes_ok, failures = 0, []
    for node in PVE_NODES:
        configs = remote(node, GUEST_CMD, timeout=45, prefer_root=True)
        status = remote(node, CLUSTER_CMD, timeout=20, prefer_root=True)
        if configs is None:
            failures.append(node)
            continue
        nodes_ok += 1
        cluster = None
        if status and status.strip().startswith("["):
            try:
                parsed = json.loads(status)
                cluster = next((c["name"] for c in parsed if c.get("type") == "cluster"), None)
            except ValueError:
                cluster = None
        cluster_key = cluster or f"standalone:{node}"
        by_source["proxmox-cluster"].append({
            "child": f"server:{node}", "parent": f"group:cluster:{cluster_key}", "kind": "member_of",
            "propagation": "none", "evidence": {"cluster": cluster, "standalone": cluster is None}})
        for line in (configs or "").splitlines():
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            kind, vmid, body = parts[0].lower(), parts[1], "\t".join(parts[2:])
            row = _CONFIG_CACHE.setdefault((node, int(vmid)), {"kind": kind, "macs": [], "ips": []})
            if body.startswith("net") or body.startswith("ipconfig"):
                for item in body.split(","):
                    item = item.strip()
                    value = item.split("=", 1)[1].strip().lower() if "=" in item else ""
                    if item.startswith("hwaddr="):
                        row["macs"].append(value)
                    elif re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", value):
                        row["macs"].append(value)          # qemu: virtio=BC:24:11:..,bridge=vmbr0
                    elif item.startswith("ip=") and "/" in value:
                        row["ips"].append(value.split("/")[0])
            key, _, value = body.partition(": ")
            if key in ("hostname", "name"):
                by_source["proxmox-guest"].append({
                    "child": f"guest:{node}:{vmid}", "parent": f"server:{node}", "kind": "hosted_on",
                    "evidence": {"node": node, "vmid": int(vmid), "guest_kind": kind, "cluster": cluster_key}})
            elif re.match(r"^(rootfs|mp\d+|ide\d+|sata\d+|scsi\d+|virtio\d+)$", key):
                storage = (value.split(",")[0] or "").split(":")[0].strip()
                if storage and not storage.startswith("/"):
                    by_source["proxmox-storage"].append({
                        "child": f"guest:{node}:{vmid}", "parent": f"group:datastore:{node}:{storage}",
                        "kind": "uses_storage", "evidence": {"node": node, "vmid": int(vmid), "config": key}})
    seen = {(e["child"], e["kind"]) for e in by_source["proxmox-guest"]}
    for guest in (snapshot or {}).get("guests", []):
        key = f"guest:{guest['host']}:{guest['vmid']}"
        if (key, "hosted_on") in seen:
            continue
        by_source["proxmox-guest"].append({
            "child": key, "parent": f"server:{guest['host']}", "kind": "hosted_on",
            "evidence": {"node": guest["host"], "vmid": guest["vmid"], "guest_kind": guest["kind"],
                         "placement": "lab_cmdb_guest (last Proxmox import)"}})
    detail = f"{nodes_ok}/{len(PVE_NODES)} nodes read" + (f"; unreachable: {', '.join(failures)}" if failures else "")
    status = "ok" if nodes_ok == len(PVE_NODES) else ("partial" if nodes_ok else "failed")
    return dict(by_source), [], detail, status


def guest_config():
    if _CONFIG_CACHE:
        return _CONFIG_CACHE
    config = _CONFIG_CACHE
    for node in PVE_NODES:
        out = remote(node, GUEST_CMD, timeout=45, prefer_root=True)
        for line in (out or "").splitlines():
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            kind, vmid, body = parts[0].lower(), int(parts[1]), "\t".join(parts[2:])
            row = config.setdefault((node, vmid), {"kind": kind, "macs": [], "ips": []})
            if body.startswith("net") or body.startswith("ipconfig"):
                for item in body.split(","):
                    item = item.strip()
                    value = item.split("=", 1)[1].strip().lower() if "=" in item else ""
                    if item.startswith("hwaddr="):
                        row["macs"].append(value)
                    elif re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", value):
                        row["macs"].append(value)
                    elif item.startswith("ip=") and "/" in value:
                        row["ips"].append(value.split("/")[0])
                if body.startswith("ipconfig: "):
                    remainder = body.split(": ", 1)[-1]
                    if remainder.count(".") == 3 and "/" in remainder:
                        row["ips"].append(remainder.split("/")[0])
    return config


MAC_CACHE = Path.home() / ".cache/agents/topology-macs.json"


def cached_macs():
    try:
        return json.loads(MAC_CACHE.read_text())
    except (OSError, ValueError):
        return {}


def collect_identity(snapshot, refresh_macs=False):
    """resolves_to guest <-> server entity. Verified needs MAC/ARP/static IP; a unique name is probable."""
    guests = snapshot["guests"]
    servers = {row["host"]: row for row in snapshot["servers"]}
    reached = {row["host"] for row in snapshot.get("probes", []) if row.get("reached")}
    config = guest_config()
    def host_macs(host):
        out = remote(host, MAC_CMD, timeout=30) or ""
        return {fields[1].lower() for fields in (line.split() for line in out.splitlines()) if len(fields) == 2}
    cache = {} if refresh_macs else cached_macs()
    wanted = sorted(h for h in servers if h in reached)
    now = time.time()
    missing = [h for h in wanted if not (cache.get(h) or {}).get("macs") or now - cache[h].get("at", 0) > 86400]
    with ThreadPoolExecutor(max_workers=12) as pool:
        fresh = dict(zip(missing, pool.map(host_macs, missing)))
    for host, macs in fresh.items():
        if macs:   # an empty answer is a failed read, not a host without NICs: retry next run
            cache[host] = {"at": now, "macs": sorted(macs)}
    try:
        MAC_CACHE.parent.mkdir(parents=True, exist_ok=True)
        MAC_CACHE.write_text(json.dumps(cache))
    except OSError:
        pass
    macs_by_host = {h: set((cache.get(h) or {}).get("macs") or []) for h in wanted}
    cache.update({h: sorted(v) for h, v in macs_by_host.items()})
    print(f"identity: NIC MACs known for {sum(1 for m in macs_by_host.values() if m)}/{len(wanted)} reachable hosts "
          f"({len(missing)} fetched now)", file=sys.stderr, flush=True)
    print(f"identity: {len(servers)} hosts, {len(guests)} guests, collecting NIC MACs", file=sys.stderr, flush=True)
    arp = router_state()
    print(f"identity: router ARP entries {len(arp)}", file=sys.stderr, flush=True)
    by_name = defaultdict(list)
    mac_owner = defaultdict(list)
    for g in guests:
        by_name[(g["name"] or "").lower()].append(g)
        for mac in config.get((g["host"], g["vmid"]), {}).get("macs", []):
            mac_owner[mac].append(f"guest:{g['host']}:{g['vmid']}")
    edges, gaps = [], []
    for g in guests:
        key = f"guest:{g['host']}:{g['vmid']}"
        info = config.get((g["host"], g["vmid"]), {"macs": [], "ips": []})
        macs = [m for m in info["macs"] if len(mac_owner.get(m, [])) == 1]
        linked, why, confidence = None, None, "verified"
        for mac in macs:
            host = next((h for h, host_macs in macs_by_host.items() if mac in host_macs), None)
            if host:
                linked, why = host, {"match": "nic-mac", "mac": mac}
                break
            if mac in arp:
                linked, why = arp[mac], {"match": "router-arp", "mac": mac, "address": arp[mac]}
                break
        if not linked:
            for ip in info["ips"]:
                if ip in servers:
                    linked, why = ip, {"match": "static-ip", "address": ip}
                    break
        if not linked:
            name = (g["name"] or "").lower()
            candidates = [h for h, row in servers.items()
                          if name and name in {str(row.get("server", "")).lower(), str(row.get("host", "")).lower()}]
            if name and len(by_name[name]) == 1 and len(candidates) == 1:
                linked, why, confidence = candidates[0], {"match": "unique-name", "name": g["name"]}, "probable"
            elif name and len(by_name[name]) == 1 and len(candidates) > 1:
                # ambiguous: one guest, several servers with that name -> a person picks one in review
                for host in sorted(candidates):
                    edges.append({"child": key, "parent": f"server:{host}", "kind": "resolves_to", "propagation": "both",
                                  "state": "proposed", "confidence": "proposed",
                                  "evidence": {"match": "ambiguous-name", "name": g["name"], "candidates": len(candidates),
                                               "guest_kind": g["kind"], "vmid": g["vmid"]}})
        if linked and why:
            edges.append({"child": key, "parent": f"server:{linked}", "kind": "resolves_to", "propagation": "both",
                          "confidence": confidence, "evidence": dict(why, guest_kind=g["kind"], vmid=g["vmid"])})
            continue
        clones = len(by_name.get((g["name"] or "").lower(), []))
        dup_mac = any(len(mac_owner.get(m, [])) > 1 for m in info["macs"])
        reason = ("guest MAC is shared by cloned guests" if dup_mac else
                  f"guest name is used by {clones} guests" if clones > 1 else
                  "no NIC MAC, ARP entry, static IP or unique name match")
        gaps.append({"subject": key, "kind": "resolves_to", "reason": reason,
                     "needed": ("give the clone a unique MAC, then refresh identity" if dup_mac else
                                "run an inventory pass on this guest (no NIC MAC in its config yet)" if not info["macs"] else
                                "no inventoried host reports this guest's MAC: inventory the guest at its address, "
                                "then refresh identity"),
                     "evidence": {"host": f"server:{g['host']}", "vmid": g["vmid"], "name": g["name"],
                                  "macs": info["macs"], "clones": clones, "status": g.get("status")},
                     "weight": 10 + clones * 2 + (3 if g.get("status") == "running" else 0)})
    verified = sum(1 for e in edges if e["confidence"] == "verified")
    proposed = sum(1 for e in edges if e.get("state") == "proposed")
    scanned = sum(1 for m in macs_by_host.values() if m)
    attempted = sum(1 for h in wanted if cache.get(h))
    status = "ok" if attempted >= len(wanted) else ("partial" if attempted else "failed")
    return ({"guest-identity": edges}, gaps,
            f"{verified} verified, {len(edges) - verified - proposed} probable, {proposed} proposed, {len(gaps)} gaps, "
            f"{scanned}/{len(wanted)} reachable hosts returned NIC MACs ({attempted} attempted)",
            status)


def collect_runtime(snapshot):
    """runs_on and compose member_of, one edge per service even when both a unit and a container answer."""
    edges, seen = [], set()
    for row in snapshot["services"]:
        host = row["host"]
        if not in_nets(host):
            continue
        service_key = f"service:{host}:{row['service']}"
        kinds = {obs.get("kind") for obs in row["observations"]} & {"docker", "systemd"}
        if not kinds:
            continue
        kind = "docker" if "docker" in kinds else "systemd"
        key = (service_key, f"server:{host}", "runs_on")
        if key not in seen:
            seen.add(key)
            edges.append({"child": service_key, "parent": f"server:{host}", "kind": "runs_on",
                          "source": f"{kind}-collector", "evidence": {"kind": kind}})
        projects = {(obs.get("metadata") or {}).get("compose_project") for obs in row["observations"]
                    if obs.get("kind") == "docker"}
        for project in sorted(p for p in projects if p):
            key = (service_key, f"group:compose:{host}:{project}", "member_of")
            if key in seen:
                continue
            seen.add(key)
            edges.append({"child": service_key, "parent": f"group:compose:{host}:{project}", "kind": "member_of",
                          "propagation": "none", "source": "docker-collector",
                          "evidence": {"compose_project": project}})
    by_source = defaultdict(list)
    for edge in edges:
        by_source[edge.get("source", "runtime")].append(edge)
    return dict(by_source), [], f"{len(edges)} placement edges", "ok"


def collect_address(known):
    """runs_on for service CIs nothing else places (Kuma/route imports): service:<ip>:x -> server:<ip> when that server is
    a CI. Lets health incidents on them be carried by the host's. Re-sent every run so the source keeps them current."""
    cis = {row["key"] for row in view("cmdb_cis")["items"]}
    placed = {r["child"] for r in known if r["state"] == "current" and r.get("source") != "address"
              and r["kind"] in ("runs_on", "hosted_on", "resolves_to")}
    edges = []
    for key in sorted(cis):
        parts = key.split(":")
        if parts[0] != "service" or len(parts) < 3 or key in placed or f"server:{parts[1]}" not in cis:
            continue
        edges.append({"child": key, "parent": f"server:{parts[1]}", "kind": "runs_on", "source": "address",
                      "confidence": "probable", "evidence": {"kind": "address", "rule": "service key carries the server IP"}})
    return {"address": edges}, [], f"{len(edges)} services placed by address", "ok"


def proxy_entity(host, entities):
    """The inventory record of the proxy instance serving a host, from that host's own inventory.

    Routes are attached to the instance, not the address, so a proxy container that dies takes its
    routes with it, a host that dies takes the instance and therefore the routes, and a proxy that
    later moves to another host is recorded as a move instead of a new route. Falls back to the host
    itself when the container name is not identifiable from the inventory.
    """
    names = {key: (details.get("name") or key.rsplit(":", 1)[-1])
             for key, details in entities.items() if key.startswith(f"service:{host}:")}
    exact = sorted(key for key, name in names.items() if name.lower() == "traefik")
    loose = sorted(key for key, name in names.items() if "traefik" in name.lower())
    pick = exact if len(exact) == 1 else loose if len(loose) == 1 else []
    return (pick[0] if pick else f"server:{host}"), (pick[0] if pick else None)


def collect_traefik(snapshot):
    entities = view("cmdb_operations").get("entities") or {}
    by_endpoint = {}
    for key, details in entities.items():
        if key.startswith("service:") and details.get("port"):
            by_endpoint[(details.get("target"), int(details["port"]))] = key
    server_addresses = {row["host"] for row in snapshot["servers"]}
    edges, gaps, ok, detail = [], [], 0, []
    for host, label in TRAEFIK:
        routers, services = traefik_api(host)
        if not routers:
            detail.append(f"{label} unavailable")
            gaps.append({"subject": f"server:{host}", "kind": "exposed_by",
                         "reason": f"{label} Traefik API unavailable on port 8080",
                         "needed": "check the Traefik API entrypoint for this instance, then refresh traefik",
                         "evidence": {"traefik": host, "label": label, "port": 8080, "target": host},
                         "weight": 6})
            continue
        ok += 1
        detail.append(f"{label} {len(routers)} routers/{len(services)} services")
        svc_map = {(s["name"] or "").split("@")[0]: s for s in services}
        proxy_parent, proxy_instance = proxy_entity(host, entities)
        for router in routers:
            if router.get("status") not in (None, "enabled"):
                continue
            name = (router.get("name") or "").split("@")[0]
            servers = lb_servers((router.get("service") or "").split("@")[0], svc_map)
            picked = None
            for candidate in servers:
                m = re.match(r"https?://([0-9.]+)(?::(\d+))?", candidate.get("url") or "")
                if m and in_nets(m.group(1)):
                    picked = (m.group(1), int(m.group(2)) if m.group(2) else None, candidate.get("url"))
                    break
            if not picked:
                continue
            route_key = f"group:route:{host}:{name}"
            # the route is served by this proxy instance: losing the container, or the host under it,
            # loses the published endpoint even though the workload behind it keeps running
            edges.append({"child": route_key, "parent": proxy_parent, "kind": "runs_on", "source": "traefik",
                          "evidence": {"traefik": host, "instance": proxy_instance or host,
                                       "router": router.get("name")}})
            target = by_endpoint.get((picked[0], picked[1])) or by_endpoint.get((picked[0], 443)) \
                or by_endpoint.get((picked[0], 80)) or (f"server:{picked[0]}" if picked[0] in server_addresses else None)
            if not target:
                gaps.append({"subject": route_key, "kind": "exposed_by", "reason": "no CMDB entity for the backend",
                             "needed": "inventory the backend host or add its service entity, then refresh traefik",
                             "evidence": {"backend": picked[2], "traefik": host, "target": picked[0],
                                          "rule": (router.get("rule") or "")[:300] or None}, "weight": 2})
                continue
            alias_set = set()
            for row in servers:
                m = re.match(r"https?://([0-9.]+)", row.get("url") or "")
                if m:
                    alias_set.add(m.group(1))
            distinct_targets = {by_endpoint.get((ip, picked[1]), by_endpoint.get((ip, 443), by_endpoint.get((ip, 80), f"server:{ip}")))
                                for ip in alias_set}
            edges.append({"child": route_key, "parent": target, "kind": "exposed_by",
                          "requirement": "optional" if len(distinct_targets) > 1 else "required",
                          "evidence": {"router": router.get("name"), "backend": picked[2], "traefik": host,
                                       "rule": (router.get("rule") or "")[:300] or None,   # Host(`x.<domain>`): MCP routes(q)
                                       "servers": len(servers), "distinct_targets": len(distinct_targets)}})
            downstream = next((h for h, _ in TRAEFIK if h != host and picked[0] == h), None)
            if downstream:
                edges.append({"child": route_key, "parent": f"server:{downstream}", "kind": "reachable_via",
                              "requirement": "optional",
                              "evidence": {"proxied_to": picked[2], "downstream_traefik": downstream}})
    detail_text = "; ".join(detail)
    status = "ok" if ok == len(TRAEFIK) else ("partial" if ok else "failed")
    return {"traefik": edges}, gaps, detail_text, status


# ---------------------------------------------------------------- main
def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="write the relationships (default is a dry run)")
    parser.add_argument("--sources", default="proxmox,storage,identity,runtime,traefik,address")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--refresh-macs", action="store_true", help="re-read host NIC MACs instead of the daily cache")
    parser.add_argument("--traefik", default="", help="comma separated traefik instances to read (default: every [traefik] instance in syndex.toml)")
    args = parser.parse_args()
    wanted = [s.strip() for s in args.sources.split(",") if s.strip()]
    if args.traefik:
        TRAEFIK[:] = []
        for item in args.traefik.split(","):
            item = item.strip()
            if item:
                host, _, label = item.partition("=")
                TRAEFIK.append((host, label or host))

    snapshot = view("inventory")
    known = view("topology", json.dumps({"list": "edges"}))["edges"]
    current = {(r["child"], r["parent"], r["kind"]): r for r in known if r["state"] == "current"}
    by_child = defaultdict(set)
    for r in known:
        if r["state"] == "current":
            by_child[(r["child"], r["kind"])].add(r["parent"])
    # every edge in any state: a proposal already queued, approved, or rejected is not sent again
    ever = {(r["child"], r["parent"], r["kind"])
            for r in view("topology", json.dumps({"list": "edges", "state": "all"}))["edges"]}
    report = {"refresh_id": None, "status": None, "sources": {}, "changes": {"added": [], "moved": [], "retired": []},
              "stale": [], "proposed": []}
    rid = None
    if args.apply:
        rid = action({"action": "cmdb_refresh_start", "summary": {"sources": wanted}}).get("refresh_id")
        report["refresh_id"] = rid

    results = {}
    try:
        if "proxmox" in wanted or "storage" in wanted:
            by_source, gaps, detail, ok = collect_proxmox(snapshot)
            results["proxmox-cluster"] = (by_source.get("proxmox-cluster", []), gaps, detail, ok)
            if "proxmox" in wanted:
                results["proxmox-guest"] = (by_source.get("proxmox-guest", []), gaps, detail, ok)
            if "storage" in wanted:
                results["proxmox-storage"] = (by_source.get("proxmox-storage", []), gaps, detail, ok)
        if "identity" in wanted:
            by_source, gaps, detail, ok = collect_identity(snapshot, args.refresh_macs)
            results["guest-identity"] = (by_source.get("guest-identity", []), gaps, detail, ok)
        if "runtime" in wanted:
            by_source, gaps, detail, ok = collect_runtime(snapshot)
            for source, edges in by_source.items():
                results[source] = (edges, gaps, detail, ok)
        if "traefik" in wanted:
            by_source, gaps, detail, ok = collect_traefik(snapshot)
            results["traefik"] = (by_source.get("traefik", []), gaps, detail, ok)
        if "address" in wanted:
            by_source, gaps, detail, ok = collect_address(known)
            results["address"] = (by_source["address"], gaps, detail, ok)
    except Exception as error:  # noqa: BLE001 - a broken collector must not stop the others
        import traceback
        traceback.print_exc()
        results["_error"] = ([], [], str(error), False)

    for source, (edges, gaps, detail, ok) in results.items():
        if source == "_error":
            report["sources"]["collector"] = {"status": "failed", "detail": detail, "edges": 0}
            continue
        seen, unique, proposals = set(), [], []
        for edge in edges:
            key = (edge["child"], edge["parent"], edge["kind"])
            if key in seen:
                continue
            seen.add(key)
            if edge.get("state") == "proposed":
                # cmdb_rel_import would demote a current single-valued parent to historical, or re-propose
                # a rejected edge; keep proposals to new, unplaced relationships only
                if key in ever or by_child.get((edge["child"], edge["kind"])):
                    continue
                proposals.append(edge)
            unique.append(edge)
        firm = [e for e in unique if e.get("state") != "proposed"]
        added = [e for e in firm if (e["child"], e["parent"], e["kind"]) not in current]
        moved = [e for e in added if by_child.get((e["child"], e["kind"]), set())]
        report["sources"][source] = {"status": ok, "detail": detail, "edges": len(firm), "proposed": len(proposals),
                                     "added": len(added), "moved": len(moved), "gaps": len(gaps)}
        if ok != "failed":   # a failed source is not imported, so its proposals are not sent
            report["proposed"] += [{k: e[k] for k in ("child", "parent", "kind")} for e in proposals]
        report["changes"]["added"] += [{k: e[k] for k in ("child", "parent", "kind")} for e in added if e not in moved]
        report["changes"]["moved"] += [{k: e[k] for k in ("child", "parent", "kind")} for e in moved]
        if ok == "failed" or not args.apply:
            continue
        scopes = sorted({e["parent"] for e in firm} | {e["child"] for e in firm})
        result = action({"action": "cmdb_rel_import", "source": source, "complete": ok == "ok", "refresh_id": rid,
                         "scope_side": "both", "scope": scopes, "edges": unique, "gaps": gaps,
                         "status": ok, "detail": detail})
        if result.get("ok"):
            report["sources"][source].update({k: result.get(k) for k in
                                              ("added", "moved", "retired", "updated", "unchanged", "changed")})
            report["changes"]["retired"] += [c for c in result.get("changes", []) if c.get("change") == "retired"]
        else:
            report["sources"][source]["status"] = "failed"
            report["sources"][source]["detail"] = result.get("error", "import failed")

    meta = view("topology", json.dumps({"list": "edges"})).get("meta") or {}
    report["stale"] = meta.get("stale") or []
    report["meta"] = {"by_kind": meta.get("by_kind"), "by_source": meta.get("by_source"),
                      "by_state": meta.get("by_state"), "gaps": meta.get("gaps")}
    if args.apply:
        statuses = [s["status"] for s in report["sources"].values()]
        overall = ("ok" if statuses and all(s == "ok" for s in statuses)
                   else "partial" if any(s in ("ok", "partial") for s in statuses) else "failed")
        action({"action": "cmdb_refresh_finish", "refresh_id": rid, "status": overall,
                "summary": {k: v for k, v in report["sources"].items()}})
        report["status"] = overall
    if args.json:
        print(json.dumps(report, indent=1))
        return 0
    print(f"topology refresh {report['refresh_id'] or '(dry run)'} status={report['status'] or 'not applied'}")
    for source, row in report["sources"].items():
        extra = "" if "added" not in row else (f" +{row['added']} -{row.get('retired', 0)} moved={row.get('moved', 0)}"
                                              f" updated={row.get('updated', 0)} unchanged={row.get('unchanged', 0)}")
        print(f"  {source:18} {row['status']:6} edges={row['edges']:4}{extra:44} gaps={row.get('gaps', 0):3} {row['detail'][:70]}")
    if report["changes"]["added"]:
        print("  added:", ", ".join(f"{c['child']}->{c['parent']}" for c in report["changes"]["added"][:6]))
    if report["changes"]["moved"]:
        print("  moved:", ", ".join(f"{c['child']}: {c['kind']} -> {c['parent']}" for c in report["changes"]["moved"][:6]))
    if report["proposed"]:
        print(f"  proposed for review ({len(report['proposed'])}):",
              ", ".join(f"{c['child']}->{c['parent']}" for c in report["proposed"][:6]))
    if report["changes"]["retired"]:
        print("  retired:", ", ".join(f"{c['child']}->{c['parent']}" for c in report["changes"]["retired"][:6]))
    if report["stale"]:
        print(f"  stale edges: {len(report['stale'])}")
    print("  by kind:", json.dumps(report["meta"].get("by_kind")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
