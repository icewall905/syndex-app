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
        if body["action"] == "patch_plan":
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
    hub, counters = FakeHub(), {"failures": 0, "plans": 0, "plan_ids": []}
    pa.handle(hub, CFG, "dry-selftest-1", mode, {"host": "192.0.2.53", "security_n": 0, "other_n": 0, "reboot": False,
                                                 "guest": "guest:192.0.2.10:505", **h}, st, "jump", counters)
    runs = [c for c in hub.calls if c["action"] == "patch_run"]
    status = runs[-1]["status"] if runs else None
    plan = any("plan script" in (c.get("detail") or "") for c in runs)
    ok = status == expect_status and plan == expect_plan
    fails += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {name}: status={status} plan={plan}")


sec = [{"name": "openssl", "from": "3.0.1", "to": "3.0.2"}]
case("nothing pending", {}, state(), "dry_run", "nothing", False)
case("security, snapshot ready", {"security_n": 1}, state(security=sec), "dry_run", "planned", False)
case("kernel security -> plan", {"security_n": 1}, state(security=[{"name": "linux-image-amd64", "kernel": True}]), "dry_run", "planned", True)
case("reboot pending -> plan", {"reboot": True}, state(reboot_required=True), "dry_run", "planned", True)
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
