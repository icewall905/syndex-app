#!/usr/bin/env python3
"""Weekly patch agent (the worker host, agents-cmdb-patch.timer): security updates only, snapshot first, roll back on failure.

Per host the daily sweep has data for (lab_host_patch, sql/patching.sql):
  protected host (Proxmox nodes, Postgres, Traefik, TrueNAS, router, ...)  -> recorded, never touched
  security updates (not kernel), guest that can be snapshotted              -> snapshot, apt-get install --only-upgrade
                                                                              <those packages>, re-run the host's health
                                                                              checks, roll the snapshot back if a check that
                                                                              was up is now down
  kernel security update, reboot needed, non-security updates waiting
  longer than patch_other_after_days, security updates without a snapshot   -> one repair-plan approval per host (kuma_gate,
                                                                              agent 'patch'): never automatic
Every host gets a lab_patch_run row; applied packages queue a re-check of that host's Wazuh CVE findings.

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


def plan_reason(h, state, why, guest):
    sec = [p["name"] for p in state["security"]]
    other = [p["name"] for p in state["other"]]
    parts = [f"Patch agent: {h.get('name') or h['host']} ({h['host']}, {state.get('os')}, {state.get('virt') or 'bare metal'})."]
    parts += [f"Why this needs you: {'; '.join(why)}."]
    if sec:
        parts.append(f"Security updates ({len(sec)}): {', '.join(sec[:12])}{', ...' if len(sec) > 12 else ''}.")
    if other:
        parts.append(f"Other updates ({len(other)}): {', '.join(other[:12])}{', ...' if len(other) > 12 else ''}.")
    if state.get("kernel_pending"):
        parts.append(f"Kernel {state['kernel_running']} is running, {state['kernel_installed']} is installed.")
    parts.append("The script runs apt-get dist-upgrade (all pending updates)"
                 + (" and reboots one minute after PLAN_OK." if "reboot" in " ".join(why) else "; it does not reboot."))
    parts.append(f"No snapshot is taken by this plan; rollback is the last Proxmox backup of {guest or 'this host'}. "
                 "Health checks re-run on their own after the reboot.")
    return " ".join(parts)


# ------------------------------------------------------------------ one host

def handle(hub, cfg, run_id, mode, h, state, jump, counters):
    host = h["host"]
    rec = {"action": "patch_run", "run_id": run_id, "mode": mode, "host": host, "guest": h.get("guest")}
    if h.get("protected"):
        if h["security_n"] or h["reboot"] or h["other_n"]:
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

    # --- approval part
    if why:
        script = plan_script(state, reboot or bool(ksec))
        base = {**rec, "held": held, "final": True, **({"id": row["id"], "packages": sec} if row else {})}
        auto = f"{len(sec)} security updates automatic ({', '.join(names)}); " if row else ""
        done = row and mode == "apply"   # keep the outcome of the automatic part as the row's status
        if mode == "dry_run":
            hub.action({**base, "status": "planned",
                        "detail": auto + "would ask Robin: " + "; ".join(why) + "\n--- plan script ---\n" + script})
        elif counters["plans"] >= cfg["max_plans"]:
            hub.action({**base, **({} if done else {"status": "skipped"}),
                        "detail": auto + f"approval not requested: {cfg['max_plans']} plans already this run ({'; '.join(why)})"})
        else:
            r = hub.action({"action": "patch_plan", "host": host, "command": script, "reason": plan_reason(h, state, why, h.get("guest"))})
            counters["plans"] += 0 if r.get("existing") else 1
            counters["plan_ids"].append((r.get("id"), host, script))
            hub.action({**base, **({} if done else {"status": "plan_requested"}), "plan_id": r.get("id"),
                        "detail": auto + f"asked Robin (plan #{r.get('id')}{', already open' if r.get('existing') else ''}): " + "; ".join(why)})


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


def wait_for_plans(hub, jump, plan_ids, minutes=16):
    """Robin can approve during the approval window; an approved plan runs here (as root, sudo shimmed).
    Unanswered plans expire and stay in the Inbox for 24 h as late plans (the hub runs them)."""
    pending = {pid: (host, script) for pid, host, script in plan_ids if pid}
    deadline = time.time() + minutes * 60
    while pending and time.time() < deadline:
        time.sleep(30)
        for pid in list(pending):
            st = hub.action({"action": "patch_poll", "plan_id": pid}).get("status")
            if st == "pending":
                continue
            host, script = pending.pop(pid)
            if st == "approved":
                out = remote(jump, host, 'sudo() { [ "$1" = -n ] && shift; "$@"; }\n' + script, timeout=3600) or "ssh failed"
                log(f"plan #{pid} on {host}: {'PLAN_OK' if 'PLAN_OK' in out else 'FAILED'}")
                hub.action({"action": "patch_run", "run_id": RUN["id"], "mode": "apply", "host": host, "status":
                            "plan_ok" if re.search(r"(^|\n)PLAN_OK(\n|$)", out) else "plan_failed", "plan_id": pid, "final": True,
                            "detail": f"approved plan #{pid} ran:\n" + out[-2000:]})
            else:
                log(f"plan #{pid} on {host}: {st}")


RUN = {}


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
    run_id = RUN["id"] = f"{'apply' if mode == 'apply' else 'dry'}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    hosts = [h for h in cfg["hosts"] if not args.host or h["host"] in args.host]
    # containers first (cheapest to roll back), then VMs, then the rest
    hosts.sort(key=lambda h: ({"lxc": 0, "kvm": 1, "qemu": 1}.get(h.get("virt") or "", 2), tuple(int(x) for x in h["host"].split("."))))
    log(f"{run_id}: {len(hosts)} hosts, mode {mode}")
    counters = {"failures": 0, "plans": 0, "plan_ids": []}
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
    if mode == "apply" and counters["plan_ids"]:
        wait_for_plans(hub, args.jump, counters["plan_ids"])
    report(hub, run_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
