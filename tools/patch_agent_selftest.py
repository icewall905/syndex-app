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
sys.exit(1 if fails else 0)
