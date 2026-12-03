#!/usr/bin/env python3
"""Monthly restore test on the worker host (a Proxmox node that sees the PBS storage): restore the newest PBS
snapshot of one family guest to a scratch VMID with networking removed,
boot it, check it comes up, record the result for the Syndex health check, destroy it.

Rotation: one guest per run, in ROTATION order (state file). `--guest NAME` picks one, `--dry-run` only plans.
Result: STATE_DIRECTORY/result.json ({"ok", "finished", "guest", "volid", "detail"}); `syndex-ro artifact
restore-test` on that host reads it, its health check `server:<address>#restore-test` alerts when the last
run failed or the last success is older than the limit.
"""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])

import argparse
import fcntl
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), "/usr/local/lib/agents-cmdb"]
from siteconf import get  # noqa: E402

# [restore_test] in the site config (tools/siteconf.py)
NODE = get("restore_test.node")            # Proxmox node this runs on (the worker host)
STORE = get("restore_test.store")          # PBS storage on NODE holding the backups (root namespace)
TARGET = get("restore_test.target")        # storage the scratch guest is restored to
SCRATCH = 9990
TAG = "syndex-restore-test"
NETWORK_UNIT = re.compile(r"^(wg-quick@|openvpn|tailscale|netbird|zerotier|.*wait-online|.*-online\.|"
                          r"remote-fs|nfs|rpc|.*\.automount$|mnt-.*\.mount$|ntp|chrony|systemd-timesyncd)")
POOL_LIMIT_PCT = 80        # skip when the restored disks would push the thin pool past this
# (type, PBS backup id, backup note = guest name). Guests with PCI passthrough cannot boot on NODE and are not
# in the rotation.
ROTATION = [tuple(g) for g in get("restore_test.rotation")]


def run(*cmd, timeout=600, check=True):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd[:3])} failed ({p.returncode}): {(p.stderr or p.stdout).strip()[-400:]}")
    return p.stdout


def pvesh(path, **params):
    args = [f"--{k}={v}" for k, v in params.items()]
    return json.loads(run("pvesh", "get", path, *args, "--output-format", "json", timeout=120))


def newest_snapshot(kind, vmid, name):
    items = [v for v in pvesh(f"/nodes/{NODE}/storage/{STORE}/content", content="backup", vmid=vmid)
             if v["volid"].startswith(f"{STORE}:backup/{kind}/{vmid}/")
             and ((v.get("notes") or "").split() or [""])[0] == name]
    if not items:
        raise RuntimeError(f"no {STORE} snapshot of {kind}/{vmid} with note {name}")
    return max(items, key=lambda v: v["ctime"])


def scratch_exists():
    return any(r.get("vmid") == SCRATCH for r in pvesh("/cluster/resources", type="vm"))


def destroy_scratch():
    """Remove the scratch guest, but only one this script made (tagged)."""
    if not scratch_exists():
        return
    for kind, tool in (("lxc", "pct"), ("qemu-server", "qm")):
        conf = Path(f"/etc/pve/nodes/{NODE}/{kind}/{SCRATCH}.conf")
        if conf.exists():
            if TAG not in conf.read_text():
                raise RuntimeError(f"VMID {SCRATCH} exists and is not a restore-test guest; not touching it")
            run(tool, "stop", str(SCRATCH), timeout=180, check=False)
            run(tool, "destroy", str(SCRATCH), "--purge", "1", timeout=600)
            return
    raise RuntimeError(f"VMID {SCRATCH} exists on another node")


def pool_check(size_bytes):
    out = run("lvs", "--noheadings", "--units", "b", "--nosuffix", "-o", "lv_size,data_percent", "pve/data")
    size, pct = out.split()
    projected = float(pct) + 100 * size_bytes / float(size)
    if projected > POOL_LIMIT_PCT:
        raise RuntimeError(f"thin pool would reach {projected:.0f}% (limit {POOL_LIMIT_PCT}%)")


def strip_ct_config():
    """No network, no host bind mounts, no raw lxc.* lines (device/bind entries from the source host)."""
    conf = Path(f"/etc/pve/lxc/{SCRATCH}.conf")
    text = conf.read_text().split("\n[", 1)        # keep snapshot sections untouched (there should be none)
    keep = []
    for line in text[0].splitlines():
        key, _, value = line.partition(":")
        if re.fullmatch(r"net\d+|lxc\..*|hookscript|onboot|startup|tags", key) or \
                (re.fullmatch(r"mp\d+", key) and value.strip().startswith("/")):
            continue
        keep.append(line)
    keep += ["onboot: 0", f"tags: {TAG}"]
    conf.write_text("\n".join(keep) + "\n" + ("[" + text[1] if len(text) > 1 else ""))


def strip_vm_config(memory_mb):
    conf = pvesh(f"/nodes/{NODE}/qemu/{SCRATCH}/config")
    drop = [k for k in conf if re.fullmatch(r"net\d+|usb\d+|hostpci\d+|serial\d+|parallel\d+|hookscript|startup", k)]
    args = ["qm", "set", str(SCRATCH), "--onboot", "0", "--tags", TAG]
    if int(conf.get("memory", 0)) > memory_mb:
        args += ["--memory", str(memory_mb), "--balloon", "0"]
    if drop:
        args += ["--delete", ",".join(drop)]
    run(*args)
    return int(conf.get("agent", "0").split(",")[0].replace("enabled=", "") or 0)


def wait_ct_boot(deadline):
    last = ""
    while time.monotonic() < deadline:
        p = subprocess.run(["pct", "exec", str(SCRATCH), "--", "systemctl", "is-system-running"],
                           capture_output=True, text=True, timeout=30)
        last = p.stdout.strip() or p.stderr.strip()
        if last in ("running", "degraded"):
            failed = run("pct", "exec", str(SCRATCH), "--", "systemctl", "list-units", "--state=failed",
                         "--no-legend", "--plain", check=False).split()
            units = [u for u in failed if u.endswith((".service", ".mount", ".socket"))]
            return f"systemd {last}" + (f", failed without network: {', '.join(units[:8])}" if units else "")
        time.sleep(5)
    # Without a NIC, units that need the network (WireGuard, wait-online, network mounts) keep systemd in
    # "starting". That still counts as booted when nothing else is pending.
    jobs = run("pct", "exec", str(SCRATCH), "--", "systemctl", "list-jobs", "--no-legend", "--plain", check=False)
    pending = [line.split()[1] for line in jobs.splitlines() if len(line.split()) > 1]
    blocking = [u for u in pending if not u.endswith(".target") and not NETWORK_UNIT.search(u)]
    if last == "starting" and pending and not blocking:
        waiting = sorted(u for u in pending if not u.endswith(".target"))
        return f"systemd starting, only network units pending without a NIC: {', '.join(waiting)}"
    raise RuntimeError(f"container did not finish booting (systemd: {last or 'no answer'}; "
                       f"pending: {', '.join(blocking or pending) or 'none'})")


def wait_vm_boot(deadline, agent):
    while time.monotonic() < deadline:
        status = pvesh(f"/nodes/{NODE}/qemu/{SCRATCH}/status/current")["status"]
        if status != "running":
            raise RuntimeError(f"VM stopped after start (status {status})")
        if agent and subprocess.run(["qm", "agent", str(SCRATCH), "ping"], capture_output=True, timeout=20).returncode == 0:
            return "guest agent answers"
        time.sleep(10)
    if agent:
        raise RuntimeError("VM runs but its guest agent never answered")
    return "VM kept running for the whole boot window (no guest agent to ask)"


def restore_and_boot(kind, vmid, name, volid, size, memory_mb, boot_seconds):
    destroy_scratch()
    pool_check(size)
    if kind == "ct":
        run("pct", "restore", str(SCRATCH), volid, "--storage", TARGET, "--unique", "1", "--start", "0",
            "--hostname", "restore-test", timeout=7200)
        strip_ct_config()
        run("pct", "start", str(SCRATCH), timeout=300)
        return wait_ct_boot(time.monotonic() + boot_seconds)
    run("qmrestore", volid, str(SCRATCH), "--storage", TARGET, "--unique", "1", timeout=7200)
    agent = strip_vm_config(memory_mb)
    run("qm", "start", str(SCRATCH), timeout=300)
    return wait_vm_boot(time.monotonic() + boot_seconds, agent)


def check_restored_application(kind, command):
    """Run an explicitly configured check inside the isolated scratch guest."""
    if not isinstance(command, list) or not command or not all(
        isinstance(arg, str) and arg for arg in command
    ):
        raise ValueError("restore application check must be a non-empty list of arguments")
    if kind == "ct":
        prefix = ["pct", "exec", str(SCRATCH), "--"]
    else:
        prefix = ["qm", "guest", "exec", str(SCRATCH), "--timeout", "60", "--"]
    process = subprocess.run([*prefix, *command], capture_output=True, text=True, timeout=75)
    if process.returncode:
        raise RuntimeError(f"restore application check failed (exit {process.returncode})")
    if kind == "vm":
        result = json.loads(process.stdout)
        if result.get("exited") != 1 or result.get("exitcode") != 0:
            raise RuntimeError("restore application check failed inside the VM")


def write_json(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1) + "\n")
    tmp.replace(path)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--guest", help="guest name from the rotation (default: next in turn)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--boot-seconds", type=int, default=300)
    ap.add_argument("--memory-mb", type=int, default=2048, help="cap VM memory for the test")
    args = ap.parse_args()

    state_dir = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/syndex-restore-test"))
    state_dir.mkdir(parents=True, exist_ok=True)
    lock = open(state_dir / "lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    rot_file = state_dir / "rotation.json"
    nxt = json.loads(rot_file.read_text()).get("next", 0) if rot_file.exists() else 0

    if args.guest:
        matches = [i for i, g in enumerate(ROTATION) if g[2] == args.guest]
        if not matches:
            sys.exit(f"unknown guest {args.guest}; rotation: {', '.join(g[2] for g in ROTATION)}")
        index = matches[0]
    else:
        index = nxt % len(ROTATION)
    kind, vmid, name = ROTATION[index]

    started = time.time()
    result = {"ok": False, "guest": name, "source": f"{STORE} {kind}/{vmid}", "volid": None, "started": int(started)}
    try:
        snap = newest_snapshot(kind, vmid, name)
        result["volid"] = snap["volid"]
        result["snapshot_age_hours"] = round((started - snap["ctime"]) / 3600, 1)
        if args.dry_run:
            print(f"would restore {snap['volid']} ({snap['size'] / 2**30:.1f} GiB) to {SCRATCH} on {TARGET}")
            return
        result["detail"] = restore_and_boot(kind, vmid, name, snap["volid"], snap["size"],
                                            args.memory_mb, args.boot_seconds)
        checks = get("restore_test.application_checks", {})
        if name in checks:
            result["application_check"] = "failed"
            check_restored_application(kind, checks[name])
            result["application_check"] = "passed"
        result["ok"] = True
    except Exception as e:  # noqa: BLE001 - every failure is a failed test, recorded below
        result["detail"] = str(e)
    finally:
        if not args.dry_run:
            try:
                destroy_scratch()
            except Exception as e:  # noqa: BLE001
                result["ok"] = False
                result["detail"] = f"{result.get('detail', '')}; cleanup failed: {e}"
            result["finished"] = int(time.time())
            result["seconds"] = round(time.time() - started)
            write_json(state_dir / "result.json", result)
            with open(state_dir / "history.jsonl", "a") as h:
                h.write(json.dumps(result) + "\n")
            if not args.guest:
                write_json(rot_file, {"next": index + 1})
    print(json.dumps(result))
    if not result["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
