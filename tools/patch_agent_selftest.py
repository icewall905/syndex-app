#!/usr/bin/env python3
"""Offline self-test of tools/patch_agent.py decisions (no SSH, no hub). Run: python3 tools/patch_agent_selftest.py"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import patch_agent as pa  # noqa: E402


class FakeHub:
    def __init__(self):
        self.calls = []

    def action(self, body):
        self.calls.append(body)
        if body["action"] == "patch_batch":
            return {"ok": True, "id": 900 + len(self.calls)}
        return {"ok": True, "id": len(self.calls)}

    def view(self, name, slug=""):
        return {"maintenance": True}


def state(**kw):
    base = {"ok": True, "error": None, "os": "debian 13", "virt": "lxc", "security": [], "other": [], "reboot_required": False,
            "kernel_pending": False, "kernel_running": "6.1.0-1", "kernel_installed": None}
    return {**base, **kw}


GUEST = {"node": "hypervisor-example", "node_ip": "192.0.2.10", "vmid": 505, "type": "lxc", "status": "running", "snapshots": [],
         "config": {"rootfs": "local-lvm:vm-505-disk-0,size=8G"}, "storages": {"local-lvm": "lvmthin"}}
CFG = {"other_after_days": 30, "max_plans": 5}
pa.locate = lambda jump, guest: dict(GUEST)
fails = 0


def case(name, h, st, mode, expect_status, expect_plan):
    global fails
    hub, counters = FakeHub(), {"failures": 0, "batch": []}
    pa.handle(hub, CFG, "dry-selftest-1", mode, {"host": "192.0.2.53", "security_n": 0, "other_n": 0, "reboot": False,
                                                 "guest": "guest:192.0.2.10:505", **h}, st, "jump", counters)
    runs = [c for c in hub.calls if c["action"] == "patch_run"]
    status = runs[-1]["status"] if runs else None
    plan = any("plan script" in (c.get("detail") or "") for c in runs)
    ok = status == expect_status and plan == expect_plan
    fails += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {name}: status={status} plan={plan}")
    return hub, counters, runs


sec = [{"name": "openssl", "from": "3.0.1", "to": "3.0.2"}]
case("nothing pending", {}, state(), "dry_run", "nothing", False)
case("security, snapshot ready", {"security_n": 1}, state(security=sec), "dry_run", "planned", False)
case("kernel security -> plan", {"security_n": 1}, state(security=[{"name": "linux-image-amd64", "kernel": True}]), "dry_run", "planned", True)
case("VM reboot pending -> plan", {"reboot": True}, state(reboot_required=True, virt="kvm"), "dry_run", "planned", True)
_, _, runs = case("container reboot pending -> restart", {"reboot": True}, state(reboot_required=True), "dry_run", "planned", False)
assert "would restart container 505" in runs[-1]["detail"], runs[-1]
case("container on the restart-ask list -> plan", {"reboot": True, "restart_ask": True}, state(reboot_required=True),
     "dry_run", "planned", True)

# apply: the container restarts and its checks are re-run; a check that stays down fails the host
cmds = []
pa.node_cmd = lambda jump, g, cmd, timeout=600: cmds.append(cmd) or "rc=0"
pa.host_checks = lambda hub, host: [{"name": "web"}]
pa.run_checks = lambda checks: {"web": {"status": "up"}}
pa.settle = lambda checks, before, tries=5, wait=45: ({"web": {"status": "up"}}, [])
_, _, runs = case("container restart applied", {"reboot": True}, state(reboot_required=True), "apply", "applied", False)
assert cmds == ["reboot 505 --timeout 120"] and "health checks fine" in runs[-1]["detail"], (cmds, runs[-1])
pa.settle = lambda checks, before, tries=5, wait=45: ({"web": {"status": "down"}}, ["web"])
_, counters, _ = case("container restart breaks a check", {"reboot": True}, state(reboot_required=True), "apply", "failed", False)
assert counters["failures"] == 1

# apply: hosts that need Robin go into one batch for the run, not one plan each
_, counters, runs = case("VM reboot -> batch", {"reboot": True, "name": "vm1"}, state(reboot_required=True, virt="kvm"),
                         "apply", "plan_requested", False)
assert len(counters["batch"]) == 1 and counters["batch"][0]["line"].startswith("192.0.2.53  vm1 (kvm): reboot required")
hub = FakeHub()
two = [dict(counters["batch"][0]), {**counters["batch"][0], "host": "192.0.2.54", "line": "192.0.2.54  same guest"}]
r = pa.request_batch(hub, "apply-selftest-1", two)
sent = [c for c in hub.calls if c["action"] == "patch_batch"]
assert len(sent) == 1 and sent[0]["command"].count("\n") == 0 and r["id"] >= 900, sent   # same guest twice counts once
assert [c["plan_id"] for c in hub.calls if c["action"] == "patch_run"] == [r["id"]]

# an approved batch re-checks each host: nothing left -> skipped, otherwise the plan script runs as root
states = {"192.0.2.53": state(reboot_required=True, virt="kvm"), "192.0.2.55": state()}
pa.patch_state = lambda jump, host: states[host]
ran = []
pa.remote = lambda jump, host, cmd, timeout=0: ran.append((host, cmd)) or "...\nPLAN_OK\nrebooting in 1 minute"
hub = FakeHub()
cfg = {**CFG, "hosts": [{"host": "192.0.2.56", "protected": "Postgres"}],
       "approved_batches": [{"id": 77, "command": "192.0.2.53  vm1: reboot\n192.0.2.55  ct: reboot\n192.0.2.56  db: reboot"}]}
pa.run_batches(hub, cfg, "batch-selftest-1", "jump")
by_host = {c["host"]: c["status"] for c in hub.calls if c["action"] == "patch_run"}
assert by_host == {"192.0.2.53": "plan_ok", "192.0.2.55": "nothing", "192.0.2.56": "skipped"}, by_host
assert [h for h, _ in ran] == ["192.0.2.53"] and "shutdown -r" in ran[0][1] and ran[0][1].startswith("sudo() {")
done = [c for c in hub.calls if c["action"] == "patch_batch_done"]
assert done and done[0]["id"] == 77 and "192.0.2.53: ok" in done[0]["output"]
case("security, no guest -> plan", {"security_n": 1, "guest": None}, state(security=sec), "dry_run", "planned", True)
case("protected host", {"security_n": 1, "protected": "Postgres"}, None, "dry_run", "skipped", False)
case("other updates young -> nothing", {"other_n": 2, "other_since": "2026-11-28T00:00:00+00:00"},
     state(other=[{"name": "vim"}]), "dry_run", "nothing", False)
case("other updates old -> plan", {"other_n": 2, "other_since": "2026-09-01T00:00:00+00:00"},
     state(other=[{"name": "vim"}]), "dry_run", "planned", True)
GUEST["config"] = {"rootfs": "local:505/vm-505-disk-0.raw"}
GUEST["storages"] = {"local": "dir"}
case("security, dir storage -> plan", {"security_n": 1}, state(security=sec), "dry_run", "planned", True)
assert "shutdown -r" in pa.plan_script(state(), True) and "shutdown" not in pa.plan_script(state(), False)

# Proxmox nodes: one node batch per run with the worker's node last; 'off' only records them
pa.NODE_IPS.update({"pve-a": "192.0.2.10", "pve-b": "192.0.2.11", "pve-w": "192.0.2.12"})
pa.worker_ip = lambda: "192.0.2.12"
NODE = {"security_n": 1, "other_n": 0, "reboot": True, "guest": None, "protected": "Proxmox node"}
hub, counters = FakeHub(), {"failures": 0, "batch": [], "nodes": []}
for ip in ("192.0.2.12", "192.0.2.10"):
    pa.handle(hub, CFG, "apply-selftest-2", "apply", {**NODE, "host": ip}, None, "jump", counters)
assert len(counters["nodes"]) == 2 and {c["status"] for c in hub.calls} == {"plan_requested"}, hub.calls
pa.node_request_batch(hub, "apply-selftest-2", counters["nodes"])
sent = [c for c in hub.calls if c["action"] == "patch_batch"][-1]["command"].splitlines()
assert [l.split()[:2] for l in sent] == [["192.0.2.10", "node-reboot"], ["192.0.2.12", "node-reboot"]], sent
hub, counters = FakeHub(), {"failures": 0, "batch": [], "nodes": []}
pa.handle(hub, {**CFG, "node_reboots": "off"}, "apply-selftest-3", "apply", {**NODE, "host": "192.0.2.10"}, None, "jump", counters)
assert not counters["nodes"] and hub.calls[-1]["status"] == "skipped"


# rolling: node a updates, reboots and comes back; node b loses a guest -> stop before the worker's node
class Clock:
    now = 0.0

    def monotonic(self):
        self.now += 30
        return self.now

    def sleep(self, s):
        self.now += s


pa.time = Clock()
states = {ip: state(reboot_required=True) for ip in ("192.0.2.10", "192.0.2.11", "192.0.2.12")}
pa.patch_state = lambda jump, host: states[host]
seen = {}


def guests(jump, host, name):
    seen[host] = seen.get(host, 0) + 1
    return {("lxc", 1), ("lxc", 2)} if host == "192.0.2.10" or seen[host] == 1 else {("lxc", 1)}


pa.running_guests = guests
ran = []
pa.remote = lambda jump, host, cmd, timeout=0: ran.append((host, cmd)) or ("1.0 0.5" if cmd == "cat /proc/uptime" else "PLAN_OK")
pa.settle = lambda checks, before, tries=5, wait=45: ({"web": {"status": "up"}}, [])
hub = FakeHub()
pa.run_batches(hub, {**CFG, "hosts": [], "approved_batches": [{"id": 78, "command":
               "192.0.2.12 node-reboot pve-w: x\n192.0.2.10 node-reboot pve-a: x\n192.0.2.11 node-reboot pve-b: x"}]}, "batch-selftest-2", "jump")
by_host = {c["host"]: (c["status"], c["detail"]) for c in hub.calls if c["action"] == "patch_run"}
assert by_host["192.0.2.10"][0] == "plan_ok" and "2 guests back" in by_host["192.0.2.10"][1], by_host
assert by_host["192.0.2.11"][0] == "failed" and "lxc 2" in by_host["192.0.2.11"][1], by_host
assert "192.0.2.12" not in by_host and "192.0.2.12" not in {h for h, _ in ran}, (by_host, ran)
done = [c for c in hub.calls if c["action"] == "patch_batch_done"]
assert done and done[0]["id"] == 78 and "192.0.2.11: guests missing, stopped" in done[0]["output"], done
print("ok   rolling node batch")
sys.exit(1 if fails else 0)
