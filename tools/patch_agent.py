#!/usr/bin/env python3
"""Weekly patch agent (the worker host, agents-cmdb-patch.timer): security updates only, snapshot first, roll back on failure.

Per host the daily sweep has data for (lab_host_patch, sql/patching.sql):
  protected host (Proxmox nodes, Postgres, Traefik, TrueNAS, router, ...)  -> recorded, never touched
  security updates (not kernel), guest that can be snapshotted              -> snapshot, apt-get install --only-upgrade
                                                                              <those packages>, re-run the host's health
                                                                              checks, roll the snapshot back if a check that
                                                                              was up is now down
  container (LXC) whose only open item is a restart                          -> restart it (pct reboot), re-run its health
                                                                              checks; a check that was up and stays down
                                                                              fails the host
  Proxmox node with updates or a pending reboot (patch_node_reboots = ask)  -> one node batch per run (approval, no deadline):
                                                                              rolling, one node at a time: dist-upgrade,
                                                                              reboot if needed, wait until the node, every
                                                                              guest that was running and the node's checks are
                                                                              back, then the next node; a failure stops it. The
                                                                              worker's own node goes last.
  kernel security update, reboot needed, non-security updates waiting
  longer than patch_other_after_days, security updates without a snapshot   -> one approval per run for all such hosts (a
                                                                              'patch_batch' in Approvals, no deadline): never
                                                                              automatic
The timer runs nightly. The full run happens weekly; on the other nights only an approved batch runs, re-checking each
host first (a host with nothing left is skipped). Every host gets a lab_patch_run row; applied packages queue a re-check
of that host's Wazuh CVE findings.

    patch_agent.py                  dry run: read-only, records what it would do (the report)
    patch_agent.py --apply          apply, only when lab_settings patch_mode = 'apply' and the maintenance window is open
    patch_agent.py --host IP ...    only these hosts
    patch_agent.py --report RUN_ID  print a recorded run
"""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])

import argparse
import json
import os
import re
import shlex
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import health_engine  # noqa: E402
from collect_inventory import KERNEL_PKG, patch_state, remote  # noqa: E402
import cmdb_worker  # noqa: E402
from siteconf import get, lab_base  # noqa: E402

SNAP_PREFIX = "syndex_patch_"
SNAP_TYPES = {"lvmthin", "zfspool", "zfs", "rbd", "btrfs"}   # snapshot-capable storage; dir/nfs/cifs only for qcow2 VM disks
FILE_TYPES = {"dir", "nfs", "cifs", "glusterfs", "cephfs"}
APT_OPTS = "-y -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
APT_ENV = "DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a"
MAX_FAILURES = 2   # stop applying after this many rollbacks / failures in one run


def log(msg):
    print(msg, flush=True)


class Hub:
    def __init__(self, base, token):
        self.base, self.token = base.rstrip("/"), token

    def action(self, body):
        return cmdb_worker.call(self.base, self.token, "/labagent-action", {**body, "actor": "patch"})

    def view(self, name, slug=""):
        return self.action({"action": "patch_view", "view": name, "slug": slug})

    def health_checks(self):
        from urllib.parse import urlencode
        return cmdb_worker.call(self.base, self.token, "/labagent-view?" + urlencode({"view": "health_due", "slug": "all"}))


# ------------------------------------------------------------------ Proxmox guest: where it runs, can it be snapshotted

_PVESH_CACHE = {}
NODE_IPS = {}   # Proxmox node name -> address (patch_candidates "nodes")


def pvesh(jump, node_ip, path, timeout=40, cache=False):
    if cache and (node_ip, path) in _PVESH_CACHE:
        return _PVESH_CACHE[(node_ip, path)]
    out = _pvesh(jump, node_ip, path, timeout)
    if cache:
        _PVESH_CACHE[(node_ip, path)] = out
    return out


def _pvesh(jump, node_ip, path, timeout):
    out = remote(jump, node_ip, f"pvesh get {shlex.quote(path)} --output-format json", timeout=timeout)
    if out is None:
        raise RuntimeError(f"pvesh {path} on {node_ip} failed")
    return json.loads(out)


def locate(jump, guest):
    """guest:<node ip>:<vmid> -> {node, node_ip, vmid, type, status, config, storages, snapshots}. Follows migrations."""
    _, seed_ip, vmid = guest.split(":")
    vmid = int(vmid)
    res = next((r for r in pvesh(jump, seed_ip, "/cluster/resources", cache=True) if r.get("vmid") == vmid and r.get("type") in ("lxc", "qemu")), None)
    if not res:
        raise RuntimeError(f"guest {vmid} not found in the cluster of {seed_ip}")
    status = [n for n in pvesh(jump, seed_ip, "/cluster/status", cache=True) if n.get("type") == "node"]
    local = next((n["name"] for n in status if n.get("local")), None)
    node_ip = seed_ip if res["node"] == local else NODE_IPS.get(res["node"])
    if not node_ip:
        raise RuntimeError(f"guest {vmid} runs on node {res['node']}, whose address the CMDB does not know")
    base = f"/nodes/{res['node']}/{res['type']}/{vmid}"
    return {"node": res["node"], "node_ip": node_ip, "vmid": vmid, "type": res["type"], "status": res.get("status"),
            "config": pvesh(jump, node_ip, base + "/config"),
            "storages": {s["storage"]: s["type"] for s in pvesh(jump, node_ip, "/storage", cache=True)},
            "snapshots": [s["name"] for s in pvesh(jump, node_ip, base + "/snapshot") if s.get("name") != "current"]}


def snapshot_problem(g):
    """None when every disk/volume of the guest is on snapshot-capable storage, else why not."""
    cfg, bad = g["config"], []
    keys = [k for k in cfg if re.fullmatch(r"rootfs|mp\d+", k)] if g["type"] == "lxc" else \
           [k for k in cfg if re.fullmatch(r"(scsi|virtio|sata|ide)\d+|efidisk0|tpmstate0", k)]
    for k in keys:
        val = str(cfg[k])
        if "media=cdrom" in val or val.startswith("none"):
            continue
        vol = val.split(",")[0]
        if vol.startswith("/"):        # bind mount / passthrough: not part of a container snapshot
            continue
        store = vol.split(":")[0]
        kind = g["storages"].get(store, "?")
        if kind in SNAP_TYPES or (g["type"] == "qemu" and kind in FILE_TYPES and (vol.endswith(".qcow2") or "format=qcow2" in val)):
            continue
        bad.append(f"{k} on {store} ({kind})")
    return ("not snapshot-capable: " + ", ".join(bad)) if bad else None


def snapshot_readiness(jump, h):
    if not h.get("guest"):
        return "snapshot: no Proxmox guest known (security updates would go to Robin)"
    try:
        g = locate(jump, h["guest"])
    except RuntimeError as error:
        return f"snapshot: guest lookup failed ({error})"
    why = snapshot_problem(g)
    where = f"{g['type']} {g['vmid']} on {g['node']}"
    return f"snapshot: {where} {why} (security updates would go to Robin)" if why else f"snapshot ready ({where})"


def node_cmd(jump, g, cmd, timeout=600):
    tool = "pct" if g["type"] == "lxc" else "qm"
    out = remote(jump, g["node_ip"], f"{tool} {cmd} 2>&1; echo \"rc=$?\"", timeout=timeout)
    if out is None or not out.rstrip().endswith("rc=0"):
        raise RuntimeError(f"{tool} {cmd} on {g['node']}: {(out or 'ssh failed').strip()[-300:]}")
    return out


# ------------------------------------------------------------------ health checks of one host

def host_checks(hub, host):
    data = hub.health_checks()
    want = []
    for c in data.get("checks", []):
        e, kind = c["spec"]["entity"], c["spec"]["kind"]
        if kind in ("patches", "certs", "inventory") or c["spec"].get("enabled") is False:
            continue
        if e == f"server:{host}" or e.startswith(f"service:{host}:") or c["spec"].get("host") == host:
            want.append(c)
    return want


def run_checks(checks):
    if not checks:
        return {}
    ro = cmdb_worker.batched_ro(checks) if os.path.exists(cmdb_worker.RO_KEY) else None
    secrets = cmdb_worker.load_secrets()
    return {c["id"]: health_engine.run(c["spec"], ro=ro, secrets=secrets) for c in checks}


def broken(before, after):
    """Checks that were up/degraded before and are down now."""
    return sorted(k for k, r in after.items() if r["status"] == "down" and before.get(k, {}).get("status") in ("up", "degraded"))


def settle(checks, before, tries=5, wait=45):
    after = {}
    time.sleep(20)
    for i in range(tries):
        after = run_checks(checks)
        if not broken(before, after):
            return after, []
        if i + 1 < tries:
            time.sleep(wait)
    return after, broken(before, after)


def summary(results):
    return {k: r["status"] for k, r in results.items()}


# ------------------------------------------------------------------ approval plans (repair plans, Robin decides)

def plan_script(state, reboot):
    lines = ["export LC_ALL=C",
             "sudo -n apt-get update -qq || exit 1",
             f"sudo -n env {APT_ENV} apt-get {APT_OPTS} dist-upgrade || exit 1",
             "sudo -n dpkg --audit | grep -q . && { sudo -n dpkg --audit; exit 1; }"]
    if reboot:
        lines += ["echo PLAN_OK", "echo 'rebooting in 1 minute'", "sudo -n shutdown -r +1 'Syndex patch plan: reboot after updates'"]
    else:
        lines += ["if [ -e /var/run/reboot-required ]; then echo 'NOTE: a reboot is now required'; fi", "echo PLAN_OK"]
    return "\n".join(lines)


# ------------------------------------------------------------------ one host

def handle(hub, cfg, run_id, mode, h, state, jump, counters):
    host = h["host"]
    rec = {"action": "patch_run", "run_id": run_id, "mode": mode, "host": host, "guest": h.get("guest")}
    if h.get("protected"):
        if (h["security_n"] or h["reboot"] or h["other_n"]) and host in NODE_IPS.values() \
                and cfg.get("node_reboots", "ask") == "ask":
            name = next(n for n, ip in NODE_IPS.items() if ip == host)
            counters["nodes"].append({"host": host, "row": None, "line": f"{host} node-reboot {name}: {h['security_n']} security, "
                                      f"{h['other_n']} other, reboot {'needed' if h['reboot'] else 'if the update asks'}"})
            hub.action({**rec, "status": "plan_requested" if mode == "apply" else "planned", "final": True,
                        "detail": f"Proxmox node: rolling update and reboot {'requested in the node batch' if mode == 'apply' else 'would be requested'}; "
                        f"{h['security_n']} security, {h['other_n']} other, reboot {'needed' if h['reboot'] else 'not needed'}",
                        "held": {"security": h["security_n"], "other": h["other_n"], "reboot": h["reboot"]}})
        elif h["security_n"] or h["reboot"] or h["other_n"]:
            hub.action({**rec, "status": "skipped", "final": True, "detail": f"protected host ({h['protected']}): not patched by the agent; "
                        f"{h['security_n']} security, {h['other_n']} other, reboot {'needed' if h['reboot'] else 'not needed'}",
                        "held": {"security": h["security_n"], "other": h["other_n"], "reboot": h["reboot"]}})
        return
    if not state["ok"]:
        hub.action({**rec, "status": "skipped", "final": True, "detail": f"could not read the host: {state.get('error')}"})
        return
    if state.get("error"):
        hub.action({**rec, "status": "skipped", "final": True, "detail": f"apt is not healthy: {state['error']}"})
        return
    sec = [p for p in state["security"] if not KERNEL_PKG.match(p["name"])]
    ksec = [p for p in state["security"] if KERNEL_PKG.match(p["name"])]
    reboot = state["reboot_required"] or state["kernel_pending"]
    other_old = bool(state["other"]) and h.get("other_since") and \
        (datetime.now(timezone.utc) - datetime.fromisoformat(h["other_since"])).days >= cfg["other_after_days"]
    why = []
    if ksec:
        why.append(f"kernel security update ({', '.join(p['name'] for p in ksec[:3])}) needs a reboot")
    if reboot:
        why.append("reboot required" + (f" (kernel {state['kernel_running']} -> {state['kernel_installed']})" if state["kernel_pending"] else ""))
    if other_old:
        why.append(f"{len(state['other'])} non-security updates waiting over {cfg['other_after_days']} days")
    held = {"kernel": [p["name"] for p in ksec], "other": len(state["other"]), "reboot": reboot}

    # --- security updates, automatic part
    g, snap_why = None, None
    if sec:
        if not h.get("guest"):
            snap_why = "no Proxmox guest known for this host (bare metal or unmapped), so no snapshot"
        else:
            try:
                g = locate(jump, h["guest"])
                snap_why = snapshot_problem(g)
                if not snap_why and g["status"] != "running":
                    snap_why = f"guest is {g['status']}"
            except RuntimeError as error:
                snap_why = f"guest lookup failed: {error}"
        if snap_why:
            why.append(f"{len(sec)} security updates but {snap_why}")
    names = [p["name"] for p in sec]
    row = None
    if sec and not snap_why:
        detail = (f"{len(sec)} security updates: {', '.join(names)}; snapshot {g['type']} {g['vmid']} on {g['node']}, "
                  f"then install, re-check health, roll back on failure")
        if mode == "dry_run":
            row = hub.action({**rec, "status": "planned", "detail": detail, "packages": sec, "held": held,
                              "guest": f"guest:{g['node_ip']}:{g['vmid']}", "final": not why})
        elif counters["failures"] >= MAX_FAILURES:
            row = hub.action({**rec, "status": "skipped", "detail": f"not applied: {counters['failures']} failures earlier in this run",
                              "packages": sec, "held": held, "final": not why})
        else:
            row = apply_security(hub, rec, jump, h, g, sec, held, counters, final=not why)
    elif not why:
        msg = "no pending updates" if not state["other"] else \
            f"no security updates; {len(state['other'])} other updates (ask after {cfg['other_after_days']} days)"
        if mode == "dry_run":   # would a security update next week be automatic? say so now
            msg += "; " + snapshot_readiness(jump, h)
        hub.action({**rec, "status": "nothing", "final": True, "held": held, "detail": msg})
        return

    # --- a container that only needs a restart restarts by itself
    if reboot and not ksec and not other_old and not snap_why and state.get("virt") == "lxc" and h.get("guest") \
            and not h.get("restart_ask"):
        try:
            g = g or locate(jump, h["guest"])
        except RuntimeError as error:
            g, why = None, why + [f"guest lookup failed: {error}"]
        if g and g["type"] == "lxc" and g["status"] == "running":
            restart_container(hub, rec, mode, jump, h, g, held, counters, row)
            return

    # --- approval part: one batch per run (main() sends it)
    if why:
        script = plan_script(state, reboot or bool(ksec))
        base = {**rec, "held": held, "final": True, **({"id": row["id"], "packages": sec} if row else {})}
        auto = f"{len(sec)} security updates automatic ({', '.join(names)}); " if row else ""
        done = row and mode == "apply"   # keep the outcome of the automatic part as the row's status
        if mode == "dry_run":
            hub.action({**base, "status": "planned",
                        "detail": auto + "would ask Robin: " + "; ".join(why) + "\n--- plan script ---\n" + script})
        else:
            r = hub.action({**base, **({} if done else {"status": "plan_requested"}),
                            "detail": auto + "in this run's approval batch: " + "; ".join(why)})
            counters["batch"].append({"host": host, "guest": h.get("guest"), "row": r.get("id"), "keep": done,
                                      "line": f"{host}  {h.get('name') or ''} ({state.get('virt') or 'bare metal'}): "
                                              f"{'; '.join(why)}" + (" + reboot" if reboot or ksec else "")})


def restart_container(hub, rec, mode, jump, h, g, held, counters, row):
    host, gkey = h["host"], f"guest:{g['node_ip']}:{g['vmid']}"
    base = {**rec, "guest": gkey, "held": held, "final": True, **({"id": row["id"]} if row else {})}
    keep = row and mode == "apply"
    if mode == "dry_run":
        hub.action({**base, "status": "planned", "detail": f"would restart container {g['vmid']} on {g['node']} (restart pending), "
                                                           "then re-check health"})
        return
    if counters["failures"] >= MAX_FAILURES:
        hub.action({**base, **({} if keep else {"status": "skipped"}),
                    "detail": f"restart not done: {counters['failures']} failures earlier in this run"})
        return
    checks = host_checks(hub, host)
    before = run_checks(checks)
    try:
        node_cmd(jump, g, f"reboot {g['vmid']} --timeout 120", timeout=300)
    except RuntimeError as error:
        counters["failures"] += 1
        hub.action({**base, "status": "failed", "detail": f"container restart failed: {error}"})
        return
    after, bad = settle(checks, before)
    if bad:
        counters["failures"] += 1
        hub.action({**base, "status": "failed", "health": {"before": summary(before), "after": summary(after), "failed": bad},
                    "detail": f"restarted container {g['vmid']} on {g['node']}; health checks still down: {', '.join(bad)}"})
        return
    hub.action({**base, **({} if keep else {"status": "applied"}), "health": {"before": summary(before), "after": summary(after)},
                "detail": f"restarted container {g['vmid']} on {g['node']} (restart pending); {len(checks)} health checks fine"})
    log(f"{host}: container restarted")


def apply_security(hub, rec, jump, h, g, sec, held, counters, final):
    host, names = h["host"], [p["name"] for p in sec]
    tool = "pct" if g["type"] == "lxc" else "qm"
    gkey = f"guest:{g['node_ip']}:{g['vmid']}"
    row = hub.action({**rec, "status": "running", "guest": gkey, "packages": sec, "held": held,
                      "detail": f"applying {len(sec)} security updates"})
    upd = lambda **kw: hub.action({**rec, "id": row["id"], "guest": gkey, **kw})
    # simulate the exact install first: refuse removals
    pkgs = " ".join(shlex.quote(n) for n in names)
    if remote(jump, host, "apt-get update -qq 2>&1 | tail -3", timeout=300) is None:
        upd(status="failed", final=True, detail="apt-get update failed; nothing changed")
        counters["failures"] += 1
        return row
    sim = remote(jump, host, f"dpkg --audit; apt-get -s {APT_OPTS} install --only-upgrade {pkgs} 2>&1", timeout=180) or ""
    if re.search(r"^Remv ", sim, re.M) or "dpkg was interrupted" in sim or re.search(r"^E: ", sim, re.M):
        upd(status="skipped", final=final, detail="install simulation wants removals or apt/dpkg is unhealthy; nothing changed:\n" + sim[-1500:])
        return row
    checks = host_checks(hub, host)
    before = run_checks(checks)
    snap = SNAP_PREFIX + datetime.now().strftime("%Y%m%d_%H%M")
    try:
        node_cmd(jump, g, f"snapshot {g['vmid']} {snap} --description 'Syndex patch agent before security updates'")
    except RuntimeError as error:
        upd(status="skipped", final=final, detail=f"snapshot failed, nothing changed: {error}")
        return row
    upd(status="running", snapshot=snap, detail=f"snapshot {snap} taken; installing {len(sec)} packages",
        health={"before": summary(before)})
    out = remote(jump, host, f"out=$(env {APT_ENV} apt-get {APT_OPTS} install --only-upgrade {pkgs} 2>&1); rc=$?; "
                 "printf '%s\\n' \"$out\" | tail -40; echo \"rc=$rc\"", timeout=1800)
    ok = bool(out) and out.rstrip().endswith("rc=0")
    after, bad = settle(checks, before) if ok else ({}, [])
    if ok and not bad:
        cleanup(jump, g, keep=snap)
        upd(status="applied", final=final, health={"before": summary(before), "after": summary(after)},
            detail=f"installed {len(sec)} security updates ({', '.join(names)}); {len(checks)} health checks fine; "
                   f"snapshot {snap} kept until next week's run")
        log(f"{host}: applied {len(sec)}")
        return row
    counters["failures"] += 1
    why = "apt-get failed:\n" + (out or "ssh failed")[-1200:] if not ok else "health checks broke: " + ", ".join(bad)
    try:
        if g["type"] == "lxc":
            node_cmd(jump, g, f"stop {g['vmid']}", timeout=300)
        node_cmd(jump, g, f"rollback {g['vmid']} {snap}", timeout=900)
        node_cmd(jump, g, f"start {g['vmid']}", timeout=300)
        rolled, still = settle(checks, before, tries=3)
        upd(status="rolled_back", final=final, health={"before": summary(before), "after": summary(after), "rolled_back": summary(rolled),
                                                       "failed": bad},
            detail=f"{why}\nRolled back to {snap} with {tool} rollback" + (f"; still down after rollback: {', '.join(still)}" if still else "; checks recovered"))
        log(f"{host}: rolled back ({why[:80]})")
    except RuntimeError as error:
        upd(status="failed", final=final, health={"before": summary(before), "after": summary(after), "failed": bad},
            detail=f"{why}\nROLLBACK FAILED: {error}. Snapshot {snap} is still there: {tool} rollback {g['vmid']} {snap} on {g['node']}")
        log(f"{host}: ROLLBACK FAILED {error}")
    return row


def cleanup(jump, g, keep):
    for name in g.get("snapshots", []):
        if name.startswith(SNAP_PREFIX) and name != keep:
            try:
                node_cmd(jump, g, f"delsnapshot {g['vmid']} {name}", timeout=600)
            except RuntimeError as error:
                log(f"could not delete old snapshot {name}: {error}")


def request_batch(hub, run_id, batch):
    """One approval for every host of this run that needs Robin. Two addresses of the same guest count once."""
    seen, lines, rows = set(), [], []
    for item in batch:
        if item["guest"] and item["guest"] in seen:
            continue
        seen.add(item["guest"])
        lines.append(item["line"][:300])
        rows.append(item)
    reason = (f"Patch agent run {run_id}: {len(rows)} host(s) need you. On approval each runs apt-get dist-upgrade (all pending "
              "updates) in the next maintenance window, then reboots if listed. Each host is re-checked first and skipped if "
              "nothing is left. No snapshot: rollback is the last Proxmox backup. A newer batch replaces this one.")
    r = hub.action({"action": "patch_batch", "command": "\n".join(lines), "reason": reason})
    for item in rows:
        if item["row"]:
            hub.action({"action": "patch_run", "run_id": run_id, "mode": "apply", "host": item["host"], "id": item["row"],
                        "final": True, "plan_id": r.get("id"), "status": "applied" if item["keep"] else "plan_requested",
                        "detail": f"waiting for approval in patch batch #{r.get('id')}"})
    log(f"patch batch #{r.get('id')}: {len(rows)} hosts" + (f" ({r.get('error')})" if r.get("error") else ""))
    return r


def worker_ip():
    """The address of the host this agent runs on (worker.ssh = user@host): its node reboots last."""
    return (get("worker.ssh") or "").rsplit("@", 1)[-1]


def node_request_batch(hub, run_id, nodes):
    """One approval for a rolling update and reboot of the Proxmox nodes that need it. The worker's node goes last."""
    me = worker_ip()
    nodes = sorted(nodes, key=lambda n: n["host"] == me)
    reason = (f"Patch agent run {run_id}: {len(nodes)} Proxmox node(s). On approval, in the next maintenance window, one node "
              "at a time: apt-get dist-upgrade, reboot if needed, then wait until the node, every guest that was running and "
              "the node's health checks are back before the next node. A node that does not come back stops the run. "
              f"The worker's own node ({me}) goes last and is checked on the next run. A newer node batch replaces this one.")
    r = hub.action({"action": "patch_batch", "command": "\n".join(n["line"][:300] for n in nodes), "reason": reason})
    log(f"node batch #{r.get('id')}: {len(nodes)} nodes" + (f" ({r.get('error')})" if r.get("error") else ""))
    return r


def running_guests(jump, host, name):
    """{(type, vmid)} running on a node, or None when it cannot be read."""
    try:
        return {(kind, g["vmid"]) for kind in ("lxc", "qemu") for g in _pvesh(jump, host, f"/nodes/{name}/{kind}", 60)
                if g.get("status") == "running"}
    except (RuntimeError, ValueError):
        return None


def wait_for(probe, timeout, every=20):
    """Poll probe() until it returns a truthy value or timeout seconds pass; returns the last value."""
    end, value = time.monotonic() + timeout, None
    while time.monotonic() < end:
        value = probe()
        if value:
            return value
        time.sleep(every)
    return value


def run_node_batch(hub, b, run_id, jump):
    """Rolling node update: one node at a time, each back and healthy before the next. Returns True when finished."""
    me = worker_ip()
    lines = [l for l in b["command"].splitlines() if l.strip()]
    lines.sort(key=lambda l: l.split(" ", 1)[0] == me)
    results, finished = [], True
    for line in lines:
        host = line.split(" ", 1)[0]
        rec = {"action": "patch_run", "run_id": run_id, "mode": "apply", "host": host, "plan_id": b["id"], "final": True}
        name = next((n for n, ip in NODE_IPS.items() if ip == host), None)
        if not name:
            hub.action({**rec, "status": "skipped", "detail": f"node batch #{b['id']}: not a known Proxmox node"})
            results.append(f"{host}: unknown node")
            continue
        if not hub.view("patch_candidates").get("maintenance"):
            results.append(f"{host}: maintenance window closed, waits for the next one")
            finished = False
            break
        state = patch_state(jump, host)
        if not state["ok"] or state.get("error"):
            hub.action({**rec, "status": "skipped", "detail": f"node batch #{b['id']}: could not read the node: {state.get('error')}"})
            results.append(f"{host}: unreadable, stopped")
            break
        reboot = state["reboot_required"] or state["kernel_pending"] or any(KERNEL_PKG.match(p["name"]) for p in state["security"])
        if not state["security"] and not state["other"] and not reboot:
            hub.action({**rec, "status": "nothing", "detail": f"node batch #{b['id']}: nothing left to do"})
            results.append(f"{host}: nothing left")
            continue
        guests = running_guests(jump, host, name)
        checks = host_checks(hub, host)
        before = run_checks(checks)
        if guests is None:
            hub.action({**rec, "status": "skipped", "detail": f"node batch #{b['id']}: could not list the node's guests"})
            results.append(f"{host}: guests unreadable, stopped")
            break
        if host == me and reboot:   # this process ends with the reboot: record first, the next run checks the result
            hub.action({**rec, "status": "running", "final": False, "detail": f"node batch #{b['id']}: updating and rebooting "
                        f"the worker's own node ({len(guests)} guests running); the next run checks the result"})
            hub.action({"action": "patch_batch_done", "id": b["id"], "output": "\n".join(results + [f"{host}: rebooting (worker node)"])})
        started = time.monotonic()
        out = remote(jump, host, 'sudo() { [ "$1" = -n ] && shift; "$@"; }\n' + plan_script(state, reboot), timeout=3600) or "ssh failed"
        if not re.search(r"(^|\n)PLAN_OK(\n|$)", out):
            hub.action({**rec, "status": "plan_failed", "detail": f"node batch #{b['id']}: update failed, rolling stopped:\n" + out[-1800:]})
            results.append(f"{host}: update FAILED, stopped")
            break
        detail = f"node batch #{b['id']}: updated"
        if reboot:
            time.sleep(90)   # shutdown -r +1
            def booted():
                up = remote(jump, host, "cat /proc/uptime", timeout=30)
                try:
                    return up and float(up.split()[0]) < time.monotonic() - started
                except (ValueError, IndexError):
                    return False
            if not wait_for(booted, 1200):
                hub.action({**rec, "status": "failed", "detail": f"{detail}; the node did not come back within 20 minutes, rolling stopped"})
                results.append(f"{host}: did not come back, stopped")
                break
            back = wait_for(lambda: (lambda now: now is not None and guests <= now)(running_guests(jump, host, name)), 900)
            missing = sorted(guests - (running_guests(jump, host, name) or set()))
            if not back and missing:
                hub.action({**rec, "status": "failed", "detail": f"{detail}, rebooted; guests not running after 15 minutes: "
                            + ", ".join(f"{t} {v}" for t, v in missing) + "; rolling stopped"})
                results.append(f"{host}: guests missing, stopped")
                break
            detail += f", rebooted, {len(guests)} guests back"
        after, bad = settle(checks, before)
        if bad:
            hub.action({**rec, "status": "failed", "detail": f"{detail}; checks still down: {', '.join(bad)}; rolling stopped"})
            results.append(f"{host}: checks down, stopped")
            break
        hub.action({**rec, "status": "plan_ok", "detail": detail + f"; {len(after)} checks fine"})
        results.append(f"{host}: ok")
        log(f"node batch #{b['id']} on {host}: ok")
    if finished:
        hub.action({"action": "patch_batch_done", "id": b["id"], "output": "\n".join(results)})
    log(f"node batch #{b['id']}: " + "; ".join(results))
    return finished


def run_batches(hub, cfg, run_id, jump):
    """Approved patch batches: re-check each host, then run its plan script as root (sudo shimmed)."""
    protected = {h["host"] for h in cfg["hosts"] if h.get("protected")}
    for b in cfg.get("approved_batches") or []:
        if b["command"].split("\n", 1)[0].split(" ")[1:2] == ["node-reboot"]:
            run_node_batch(hub, b, run_id, jump)
            continue
        results = []
        for line in b["command"].splitlines():
            host = line.split(" ", 1)[0]
            if not host:
                continue
            rec = {"action": "patch_run", "run_id": run_id, "mode": "apply", "host": host, "plan_id": b["id"], "final": True}
            if host in protected:
                hub.action({**rec, "status": "skipped", "detail": f"batch #{b['id']}: host is protected now; not run"})
                results.append(f"{host}: protected")
                continue
            state = patch_state(jump, host)
            if not state["ok"] or state.get("error"):
                hub.action({**rec, "status": "skipped", "detail": f"batch #{b['id']}: could not read the host: "
                                                                  f"{state.get('error')}"})
                results.append(f"{host}: unreadable")
                continue
            reboot = state["reboot_required"] or state["kernel_pending"] or any(KERNEL_PKG.match(p["name"]) for p in state["security"])
            if not state["security"] and not state["other"] and not reboot:
                hub.action({**rec, "status": "nothing", "detail": f"batch #{b['id']}: nothing left to do"})
                results.append(f"{host}: nothing left")
                continue
            out = remote(jump, host, 'sudo() { [ "$1" = -n ] && shift; "$@"; }\n' + plan_script(state, reboot), timeout=3600) \
                or "ssh failed"
            ok = bool(re.search(r"(^|\n)PLAN_OK(\n|$)", out))
            hub.action({**rec, "status": "plan_ok" if ok else "plan_failed",
                        "detail": f"approved batch #{b['id']} ran:\n" + out[-2000:]})
            results.append(f"{host}: {'ok' if ok else 'FAILED'}")
            log(f"batch #{b['id']} on {host}: {'PLAN_OK' if ok else 'FAILED'}")
        hub.action({"action": "patch_batch_done", "id": b["id"], "output": "\n".join(results)})


def report(hub, run_id=""):
    rows = hub.view("patch_runs", run_id)["rows"]
    if not rows:
        print("no patch runs recorded")
        return
    print(f"Patch run {rows[0]['run_id']} ({rows[0]['mode']}), {len(rows)} hosts")
    order = ["applied", "planned", "plan_requested", "rolled_back", "failed", "running", "skipped", "nothing"]
    for st in order + sorted({r["status"] for r in rows} - set(order)):
        group = [r for r in rows if r["status"] == st]
        if not group:
            continue
        print(f"\n## {st} ({len(group)})")
        for r in sorted(group, key=lambda r: tuple(int(x) for x in r["host"].split("."))):
            first, _, rest = (r.get("detail") or "").partition("\n")
            print(f"- {r['host']}: {first}")
            if rest and st in ("planned", "plan_requested", "rolled_back", "failed"):
                print("    " + rest.replace("\n", "\n    "))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="apply (needs patch_mode = apply and an open maintenance window)")
    ap.add_argument("--force-window", action="store_true", help="apply outside the maintenance window (manual runs only)")
    ap.add_argument("--host", nargs="*", default=[], help="only these hosts")
    ap.add_argument("--report", nargs="?", const="", metavar="RUN_ID", help="print a recorded run (default: the latest)")
    ap.add_argument("--base", default=None, help="labagent-view/action base (default: siteconf.lab_base())")
    ap.add_argument("--token-file", type=Path)
    ap.add_argument("--jump", default=get("jumphost.ssh"))
    args = ap.parse_args()
    token = (os.environ.get("LAB_TOKEN") if args.token_file is None else None) or \
        (args.token_file or Path(__file__).resolve().parents[1] / ".secrets/lab_token").read_text().strip()
    hub = Hub(args.base or lab_base(), token)
    if args.report is not None:
        report(hub, args.report)
        return 0
    cfg = hub.view("patch_candidates")
    if cfg["mode"] == "off":
        log("patch_mode is off: nothing to do")
        return 0
    mode = "apply" if args.apply else "dry_run"
    if mode == "apply" and cfg["mode"] != "apply":
        log(f"patch_mode is {cfg['mode']}: running as a dry run (set lab_settings patch_mode = 'apply' to enable)")
        mode = "dry_run"
    if mode == "apply" and not cfg["maintenance"] and not args.force_window:
        log("outside the maintenance window: not applying" + ("" if cfg["maintenance_enabled"] else " (the window is disabled)"))
        return 0
    NODE_IPS.update(cfg.get("nodes") or {})
    last = cfg.get("last_full_apply")
    full = mode == "dry_run" or bool(args.host) or not last or (datetime.now(timezone.utc) - datetime.fromisoformat(last)).days >= 6
    prefix = "dry" if mode == "dry_run" else "apply" if full else "batch"
    run_id = f"{prefix}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    hosts = [h for h in cfg["hosts"] if not args.host or h["host"] in args.host]
    # containers first (cheapest to roll back), then VMs, then the rest
    hosts.sort(key=lambda h: ({"lxc": 0, "kvm": 1, "qemu": 1}.get(h.get("virt") or "", 2), tuple(int(x) for x in h["host"].split("."))))
    log(f"{run_id}: {len(hosts)} hosts, mode {mode}")
    counters = {"failures": 0, "batch": [], "nodes": []}
    if mode == "apply":
        run_batches(hub, cfg, run_id, args.jump)
        if not full:
            log("full run done this week: approved batches only")
            return 0
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=8) as pool:   # fresh read-only state of every unprotected host
        fresh = dict(zip([h["host"] for h in hosts], pool.map(
            lambda h: None if h.get("protected") else patch_state(args.jump, h["host"]), hosts)))
    for h in hosts:
        try:
            handle(hub, cfg, run_id, mode, h, fresh[h["host"]], args.jump, counters)
        except Exception as error:  # noqa: BLE001 - one host must not stop the run
            log(f"{h['host']}: agent error {error}")
            hub.action({"action": "patch_run", "run_id": run_id, "mode": mode, "host": h["host"], "status": "failed",
                        "final": True, "detail": f"agent error: {type(error).__name__}: {error}"[:2000]})
            counters["failures"] += 1
    if mode == "apply" and counters["batch"]:
        request_batch(hub, run_id, counters["batch"])
    if mode == "apply" and counters["nodes"]:
        node_request_batch(hub, run_id, counters["nodes"])
    report(hub, run_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
