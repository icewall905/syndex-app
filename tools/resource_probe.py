#!/usr/bin/env python3
"""Read Linux and optional Proxmox resource data into a versioned JSON snapshot."""

import argparse
import csv
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

SNAPSHOT = Path("/var/lib/syndex-resource-probe/snapshot.json")
METRICS_CONFIG = Path("/etc/syndex-resource-probe/metrics.json")
REPORTING_POLICY = METRICS_CONFIG.with_name("reporting.json")
SCHEMA_VERSION = 1
COMMAND_ENV = {**os.environ, "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
PVE_QUERY_LOCK = threading.Lock()


def run(*args, timeout=8, accepted=None):
    result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=timeout, env=COMMAND_ENV)
    if result.returncode and (accepted is None or not accepted(result.returncode)):
        raise ValueError(f"{args[0]} exited {result.returncode}")
    return result.stdout


def available(command):
    return shutil.which(command, path=COMMAND_ENV["PATH"]) is not None


def proc_lines(name):
    return (Path("/proc") / name).read_text().splitlines()


def host_metrics(previous, boot_id):
    # Guest time is already counted in user/nice. Idle includes iowait.
    cpu_fields = {parts[0]: [int(value) for value in parts[1:9]]
                  for parts in map(str.split, proc_lines("stat")) if parts[0].startswith("cpu")}
    old = previous.get("host", {}).get("data", {}).get("cpu", {}) if previous.get("boot_id") == boot_id else {}
    cpu = {}
    for name, ticks in cpu_fields.items():
        total, idle = sum(ticks), sum(ticks[3:5])
        prior = old.get(name, {})
        elapsed = total - prior.get("total_ticks", total)
        idle_delta = idle - prior.get("idle_ticks", idle)
        percent = round(100 * (elapsed - idle_delta) / elapsed, 2) if 0 <= idle_delta <= elapsed and elapsed else None
        cpu[name] = {"total_ticks": total, "idle_ticks": idle, "used_percent": percent}

    memory = {}
    for line in proc_lines("meminfo"):
        key, value = line.split(":", 1)
        if key in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
            memory[key] = int(value.split()[0]) * 1024

    network = {}
    for line in proc_lines("net/dev")[2:]:
        name, fields = line.rsplit(":", 1)
        values = list(map(int, fields.split()))
        network[name.strip()] = dict(zip(
            ("rx_bytes", "rx_packets", "rx_errors", "rx_dropped", "tx_bytes", "tx_packets", "tx_errors", "tx_dropped"),
            values[:4] + values[8:12],
        ))

    disks = {}
    for line in proc_lines("diskstats"):
        fields = line.split()
        if len(fields) >= 14 and not fields[2].startswith(("loop", "ram")):
            disks[fields[2]] = {"read_bytes": int(fields[5]) * 512, "write_bytes": int(fields[9]) * 512,
                                "io_ms": int(fields[12]), "reads": int(fields[3]), "writes": int(fields[7])}

    return {
        "cpu": cpu, "load_average": list(os.getloadavg()),
        "uptime_seconds": float(proc_lines("uptime")[0].split()[0]),
        "memory": {"total_bytes": memory.get("MemTotal"), "available_bytes": memory.get("MemAvailable"),
                   "swap_total_bytes": memory.get("SwapTotal"), "swap_free_bytes": memory.get("SwapFree")},
        "network": network, "disk_io": disks,
    }


def filesystems():
    output = run("df", "--local", "--block-size=1", "--exclude-type=tmpfs", "--exclude-type=devtmpfs",
                 "--output=size,used,avail,pcent,fstype,target")
    mounts = []
    for line in output.splitlines()[1:]:
        size, used, available_bytes, percent, kind, mount = line.split(maxsplit=5)
        mounts.append({"mount": mount, "type": kind, "total_bytes": int(size), "used_bytes": int(used),
                       "available_bytes": int(available_bytes), "used_percent": int(percent.rstrip("%"))})
    return mounts


def temperatures():
    sensors = []
    for device in sorted(Path("/sys/class/hwmon").glob("hwmon*")):
        try:
            name = (device / "name").read_text().strip()
        except OSError:
            continue
        physical_path = device.resolve()
        identity = physical_path.parent.parent if physical_path.parent.name == "hwmon" else physical_path
        for path in sorted(device.glob("temp*_input")):
            channel = path.stem.removesuffix("_input")
            try:
                celsius = int(path.read_text().strip()) / 1000
            except (OSError, ValueError):
                continue
            try:
                label = (device / f"{channel}_label").read_text().strip()
            except OSError:
                label = channel
            sensors.append({"id": f"{identity}:{channel}", "chip": name, "label": label, "celsius": celsius})
    return sensors


def gpu_number(value, scale=1):
    try:
        return float(value) * scale
    except (ValueError, TypeError):
        return None


def gpu_sysfs(path, scale=1):
    try:
        return gpu_number(path.read_text().strip(), scale)
    except OSError:
        return None


def nvidia_gpus():
    fields = ("pci.bus_id", "name", "utilization.gpu", "memory.used", "memory.total", "temperature.gpu", "power.draw")
    output = run("nvidia-smi", "--query-gpu=" + ",".join(fields), "--format=csv,noheader,nounits")
    return [{"vendor": "nvidia", "device": pci.lower(), "name": name,
             "utilization_percent": gpu_number(busy),
             "memory_used_bytes": gpu_number(used, 1048576), "memory_total_bytes": gpu_number(total, 1048576),
             "temperature_c": gpu_number(temp), "power_watts": gpu_number(power)}
            for pci, name, busy, used, total, temp, power in csv.reader(output.splitlines(), skipinitialspace=True)]


def amd_gpus(devices):
    rows = []
    for device in devices:
        physical = device.resolve()
        hwmon = next(iter(sorted((device / "hwmon").glob("hwmon*"))), None)
        power = None
        temp = None
        if hwmon:
            temp = gpu_sysfs(hwmon / "temp1_input", 0.001)
            for name in ("power1_average", "power1_input"):
                power = gpu_sysfs(hwmon / name, 0.000001)
                if power is not None:
                    break
        rows.append({"vendor": "amd", "device": physical.name, "name": "AMD GPU",
                     "utilization_percent": gpu_sysfs(device / "gpu_busy_percent"),
                     "memory_used_bytes": gpu_sysfs(device / "mem_info_vram_used"),
                     "memory_total_bytes": gpu_sysfs(device / "mem_info_vram_total"),
                     "temperature_c": temp, "power_watts": power})
    return rows


def gpus(nvidia, amd_devices):
    rows = amd_gpus(amd_devices)
    if nvidia:
        try:
            rows.extend(nvidia_gpus())
        except (ValueError, OSError, subprocess.TimeoutExpired):
            if not rows:
                raise
    return rows


def smart_disk(device):
    path = device["name"]
    driver = device["type"]
    try:
        # Keep bitmask health failures as data. Standby and unsupported devices may have no readings.
        raw = json.loads(run("smartctl", "-n", "standby,3", "-a", "-j", "-d", driver, "--", path,
                             accepted=lambda code: 0 < code <= 255))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        return {"device": path, "driver": driver, "status": "error", "error": error_message(exc)}
    status = raw.get("smart_status", {}).get("passed")
    exit_status = raw.get("smartctl", {}).get("exit_status")
    standby = exit_status == 3 and any(
        "STANDBY" in message.get("string", "").upper() or "SLEEP" in message.get("string", "").upper()
        for message in raw.get("smartctl", {}).get("messages", [])
    )
    nvme = raw.get("nvme_smart_health_information_log", {})
    return {"device": path, "driver": driver, "model": raw.get("model_name") or raw.get("product"),
            "status": "standby" if standby else "passed" if status is True else "failed" if status is False else "unknown",
            "exit_status": exit_status, "temperature_c": raw.get("temperature", {}).get("current"),
            "power_on_hours": raw.get("power_on_time", {}).get("hours"),
            "nvme_percent_used": nvme.get("percentage_used"), "nvme_media_errors": nvme.get("media_errors"),
            "nvme_critical_warning": nvme.get("critical_warning")}


def smart():
    devices = json.loads(run("smartctl", "--scan", "-j")).get("devices", [])
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(smart_disk, devices))


def systemd():
    rows = json.loads(run("systemctl", "list-units", "--type=service", "--all", "--no-pager", "--output=json"))
    return [{"unit": row["unit"], "load": row["load"], "active": row["active"], "sub": row["sub"]}
            for row in rows]


def docker_bytes(value):
    match = re.fullmatch(r"([0-9.]+)\s*(B|[kKMGTPE]i?B)", value.strip())
    if not match:
        return None
    amount, unit = match.groups()
    if unit == "B":
        return int(float(amount))
    exponent = "KMGTPE".index(unit[0].upper()) + 1
    return round(float(amount) * (1024 if "i" in unit else 1000) ** exponent)


def docker_pair(value):
    first, separator, second = value.partition("/")
    return docker_bytes(first), docker_bytes(second) if separator else None


def docker_percent(value):
    return float(value[:-1]) if value.endswith("%") else None


def docker():
    fmt = '{{json .}}'
    rows = run("docker", "stats", "--no-stream", "--no-trunc", "--format", fmt)
    metrics = []
    for line in rows.splitlines():
        row = json.loads(line)
        memory_used, memory_limit = docker_pair(row["MemUsage"])
        rx, tx = docker_pair(row["NetIO"])
        read, written = docker_pair(row["BlockIO"])
        metrics.append({"id": row["ID"], "name": row["Name"], "cpu_percent": docker_percent(row["CPUPerc"]),
                        "memory_used_bytes": memory_used, "memory_limit_bytes": memory_limit,
                        "memory_percent": docker_percent(row["MemPerc"]), "rx_bytes": rx, "tx_bytes": tx,
                        "read_bytes": read, "write_bytes": written,
                        "pids": int(row["PIDs"]) if row["PIDs"].isdigit() else None})
    return metrics


def pve_rows(path, *options):
    # pvesh loads the Proxmox Perl stack for each command. Limit peak memory on small hosts.
    with PVE_QUERY_LOCK:
        return json.loads(run("pvesh", "get", path, "--output-format", "json", *options, timeout=8))


def pve_storage(node):
    keys = ("storage", "type", "content", "enabled", "active", "shared", "total", "used", "avail")
    return [{key: row.get(key) for key in keys} for row in pve_rows(f"/nodes/{node}/storage")]


def pve_guests(node):
    keys = ("vmid", "name", "type", "status", "cpu", "maxcpu", "mem", "maxmem", "memhost", "disk",
            "maxdisk", "netin", "netout", "diskread", "diskwrite", "uptime", "template")
    guests = []
    for row in pve_rows("/cluster/resources", "--type", "vm"):
        if row.get("node") != node or row.get("type") not in {"qemu", "lxc"}:
            continue
        guest = {key: row.get(key) for key in keys}
        # A QEMU resource row can report zero when Proxmox only knows the provisioned disk size.
        if guest["type"] == "qemu" and guest["disk"] == 0:
            guest["disk"] = None
        guests.append(guest)
    return guests


def pve_node(node):
    data = pve_rows(f"/nodes/{node}/status")
    cpu = data.get("cpuinfo", {})
    row = {"version": data.get("pveversion") or "unknown", "kernel": data.get("kversion") or "unknown",
           "cpu": data.get("cpu"), "iowait": data.get("wait"), "uptime": data.get("uptime"),
           "cores": cpu.get("cores"), "threads": cpu.get("cpus"), "sockets": cpu.get("sockets"),
           "ksm_shared_bytes": (data.get("ksm") or {}).get("shared")}
    for label, source in (("memory", "memory"), ("swap", "swap"), ("root", "rootfs")):
        row.update({f"{label}_{key}_bytes": data.get(source, {}).get(key) for key in ("total", "used", "free")})
    row.update({f"load_{period}": float(value) for period, value in zip(("1m", "5m", "15m"), data.get("loadavg", []))})
    subscription = sample_section((lambda: pve_rows(f"/nodes/{node}/subscription"), True))
    row["subscription"] = subscription.get("data", {}).get("status") or "unknown"
    return [row]


def pve_cluster():
    rows = pve_rows("/cluster/status")
    cluster = next((row for row in rows if row.get("type") == "cluster"), {})
    nodes = [row for row in rows if row.get("type") == "node"]
    return [{"cluster": cluster.get("name") or "standalone", "members": len(nodes),
             "online": sum(row.get("online") == 1 for row in nodes), "quorate": cluster.get("quorate")}]


def pve_ha():
    return [{"resource": row["id"], "state": row.get("state") or row.get("status") or "unknown",
             "present": 1} for row in pve_rows("/cluster/ha/status/current") if row.get("type") == "service"]


def pve_interfaces(node):
    return [{"interface": row["iface"], "type": row.get("type") or "unknown",
             "active": row.get("active"), "autostart": row.get("autostart")}
            for row in pve_rows(f"/nodes/{node}/network")]


def pve_replication(node):
    try:
        if not Path("/etc/pve/replication.cfg").read_bytes().strip():
            return []
    except FileNotFoundError:
        return []
    rows = pve_rows(f"/nodes/{node}/replication")
    return [{"job": row["id"], "target": row.get("target") or "unknown", "enabled": int(not row.get("disable")),
             "last_sync": row.get("last_sync"), "next_sync": row.get("next_sync"),
             "duration": row.get("duration"), "failures": row.get("fail_count")} for row in rows]


def pve_backup_jobs(node):
    rows = pve_rows("/cluster/backup")
    return [{"job": row["id"], "storage": row.get("storage") or "unknown",
             "enabled": int(bool(row.get("enabled", 1))), "next_run": row.get("next-run")}
            for row in rows if row.get("node") in (None, "", node)]


def pve_backup_tasks(node):
    rows = pve_rows(f"/nodes/{node}/tasks", "--typefilter", "vzdump", "--limit", "100")
    finished = [row for row in rows if row.get("endtime")]
    latest = max(finished, key=lambda row: row["endtime"], default=None)
    summary = {"running": sum(not row.get("endtime") for row in rows), "completed_in_window": len(finished),
               "failed_in_window": sum(row.get("status") != "OK" for row in finished)}
    if latest:
        summary.update({"last_end": latest["endtime"], "last_duration": latest["endtime"] - latest["starttime"],
                        "last_success": int(latest.get("status") == "OK")})
    return [summary]


def pve_backup_storage(node, deadline):
    stores, guests = [], []
    for store in pve_storage(node):
        if not store["active"] or "backup" not in (store["content"] or "").split(","):
            continue
        name = store["storage"]
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name):
            continue
        if time.monotonic() > deadline:
            raise TimeoutError("PVE backup catalog collection budget exceeded")
        observed = sample_section((lambda: pve_rows(f"/nodes/{node}/storage/{name}/content", "--content", "backup"), True))
        row = {"storage": name, "type": store["type"], "readable": int(observed["status"] == "ok")}
        if observed["status"] == "ok":
            backups = observed["data"]
            row.update({"backups": len(backups),
                        "latest": max((b.get("ctime") or 0 for b in backups), default=None)})
            seen = {}
            for backup in backups:
                vmid = backup.get("vmid")
                if type(vmid) is not int:
                    continue
                entry = seen.setdefault(vmid, {"storage": name, "vmid": vmid, "count": 0, "latest": 0})
                entry["count"] += 1
                stamp = backup.get("ctime") or 0
                if stamp >= entry["latest"]:
                    verified = (backup.get("verification") or {}).get("state")
                    entry.update({"latest": stamp, "latest_size_bytes": backup.get("size"),
                                  "latest_verified": int(verified == "ok") if verified else None})
            guests.extend(seen.values())
        stores.append(row)
    return {"stores": stores, "guests": guests}


def pve_guest_runtime(node, kind):
    fields = ("vmid", "status", "swap", "maxswap", "balloon", "balloon_min", "pressurecpufull", "pressurecpusome",
              "pressureiofull", "pressureiosome", "pressurememoryfull", "pressurememorysome")
    return [{**{key: row.get(key) for key in fields}, "type": kind}
            for row in pve_rows(f"/nodes/{node}/{kind}")]


def pve_guest_filesystems(node, deadline):
    rows = []
    for guest in pve_rows(f"/nodes/{node}/qemu"):
        if guest.get("status") != "running":
            continue
        vmid = guest["vmid"]
        config = Path(f"/etc/pve/qemu-server/{vmid}.conf")
        try:
            active_config = config.read_text().split("\n[", 1)[0]
        except FileNotFoundError:  # migrated or removed after the inventory read
            continue
        if not re.search(r"^agent:\s*(?:enabled=)?1(?:,|$)", active_config, re.MULTILINE):
            continue
        sample = {}
        if time.monotonic() < deadline:
            sample = sample_section((lambda: pve_rows(f"/nodes/{node}/qemu/{vmid}/agent/get-fsinfo"), True))
        data = sample.get("data")
        filesystems = data.get("result") if isinstance(data, dict) else None
        rows.append({"vmid": vmid, "type": "qemu", "mount": "", "fstype": "",
                     "collection_ok": isinstance(filesystems, list)})
        if not isinstance(filesystems, list):
            continue
        for filesystem in filesystems:
            if not isinstance(filesystem, dict):
                continue
            total = filesystem.get("total-bytes")
            used = filesystem.get("used-bytes")
            mount = filesystem.get("mountpoint")
            fstype = filesystem.get("type") or "unknown"
            if (not mount or fstype in {"squashfs", "iso9660", "erofs", "overlay", "vfat", "tmpfs"}
                    or not isinstance(total, int) or total <= 0 or not isinstance(used, int) or used < 0):
                continue
            rows.append({"vmid": vmid, "type": "qemu", "mount": mount, "fstype": fstype,
                         "total_bytes": total, "used_bytes": used, "used_percent": 100 * used / total})
    return rows


def pve_disks(node):
    return [{"device": row["devpath"], "type": row.get("type") or "unknown", "size_bytes": row.get("size"),
             "wear_remaining_percent": row.get("wearout"), "health": row.get("health") or "unknown"}
            for row in pve_rows(f"/nodes/{node}/disks/list")]


def pve_guest_snapshots():
    result = []
    for guest_type, directory in (("qemu", "qemu-server"), ("lxc", "lxc")):
        for path in (Path("/etc/pve/local") / directory).glob("*.conf"):
            if not path.stem.isdigit():
                continue
            # pmxcfs appends a config section per guest snapshot. Keep only the count and latest snaptime.
            snapshots = []
            in_snapshot = False
            for line in path.read_text().splitlines():
                if line.startswith("[") and line.endswith("]"):
                    in_snapshot = line != "[PENDING]"
                if in_snapshot and line.startswith("snaptime:"):
                    snapshots.append(int(line.split(":", 1)[1]))
            result.append({"vmid": path.stem, "type": guest_type, "count": len(snapshots),
                           "latest": max(snapshots, default=None)})
    return result


def pve_zfs():
    fields = ("size_bytes", "allocated_bytes", "free_bytes", "fragmentation_percent", "capacity_percent")
    result = []
    for line in run("zpool", "list", "-Hp", "-o", "name,size,alloc,free,frag,cap,health").splitlines():
        pool, *numbers, health = line.split()
        result.append({"pool": pool, "health": health, "healthy": int(health == "ONLINE"),
                       **{field: int(value.rstrip("%")) if value != "-" else None
                          for field, value in zip(fields, numbers)}})
    return result


def pve_ceph():
    status = pve_rows("/cluster/ceph/status")
    health = status.get("health", {}).get("status", "unknown")
    osd = status.get("osdmap", {}).get("osdmap", status.get("osdmap", {}))
    pg = status.get("pgmap", {})
    return [{"health": health, "healthy": int(health == "HEALTH_OK"),
             "quorum": len(status.get("quorum", [])), "osds": osd.get("num_osds"),
             "osds_up": osd.get("num_up_osds"), "osds_in": osd.get("num_in_osds"),
             "pgs": pg.get("num_pgs"), "objects": pg.get("num_objects"), "bytes_used": pg.get("bytes_used"),
             "bytes_avail": pg.get("bytes_avail"), "bytes_total": pg.get("bytes_total"),
             "read_bytes_per_second": pg.get("read_bytes_sec"), "write_bytes_per_second": pg.get("write_bytes_sec")}]


def pve_ceph_pools():
    rows = pve_rows("/cluster/ceph/df").get("pools", [])
    return [{"pool": row["name"], **{key: row.get("stats", {}).get(key)
                                   for key in ("bytes_used", "max_avail", "objects", "percent_used", "stored_raw")}}
            for row in rows]


def pve_updates(node):
    rows = pve_rows(f"/nodes/{node}/apt/update")
    return [{"pending": len(rows)}]


def pve_details(node, previous, now):
    ceph = available("ceph") and Path("/etc/pve/ceph.conf").exists()
    deadline = time.monotonic() + 42
    groups = {
        "node": (lambda: pve_node(node), True, 0),
        "cluster": (pve_cluster, True, 0),
        "ha": (pve_ha, True, 0),
        "interfaces": (lambda: pve_interfaces(node), True, 300),
        "replication": (lambda: pve_replication(node), True, 0),
        "backup_jobs": (lambda: pve_backup_jobs(node), True, 300),
        "backup_tasks": (lambda: pve_backup_tasks(node), True, 0),
        "backup_storage": (lambda: pve_backup_storage(node, deadline), True, 600),
        "guest_snapshots": (pve_guest_snapshots, True, 300),
        "guest_runtime_lxc": (lambda: pve_guest_runtime(node, "lxc"), True, 0),
        "guest_runtime_qemu": (lambda: pve_guest_runtime(node, "qemu"), True, 0),
        "guest_filesystem": (lambda: pve_guest_filesystems(node, deadline), True, 120),
        "disks": (lambda: pve_disks(node), True, 600),
        "zfs": (pve_zfs, available("zpool") and Path("/dev/zfs").exists(), 300),
        "ceph": (pve_ceph, ceph, 0),
        "ceph_pools": (pve_ceph_pools, ceph, 300),
        "updates": (lambda: pve_updates(node), True, 3600),
    }
    cached = previous.get("pve_details", {}).get("data", {})
    result = {}
    for name, (collector, supported, cadence) in groups.items():
        prior = cached.get(name, {})
        age = now - prior.get("sampled_at", 0)
        if supported and cadence and 0 <= age < cadence and prior.get("status") == "ok":
            result[name] = prior
        elif supported and time.monotonic() > deadline:
            result[name] = {"status": "error", "error": "PVE collection budget exceeded"}
        else:
            result[name] = {**sample_section((collector, supported)), "sampled_at": now}
    backups = result["backup_storage"]
    if backups["status"] == "ok" and isinstance(backups["data"], dict):
        result["backup_storage"] = {**backups, "data": backups["data"]["stores"]}
        result["backup_guests"] = {**backups, "data": backups["data"]["guests"]}
    elif backups["status"] == "ok" and backups == cached.get("backup_storage"):
        result["backup_guests"] = cached.get("backup_guests", {})
    return result


def error_message(exc):
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"{exc.cmd[0]} timed out after {exc.timeout}s"
    if isinstance(exc, OSError):
        return exc.strerror or type(exc).__name__
    if isinstance(exc, (KeyError, json.JSONDecodeError)):
        return "unexpected output format"
    return str(exc)


def sample_section(section):
    collector, supported = section
    if not supported:
        return {"status": "unsupported"}
    try:
        return {"status": "ok", "data": collector()}
    except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as exc:
        return {"status": "error", "error": error_message(exc)}


def collect(previous):
    node = socket.gethostname().split(".")[0]
    boot_id = proc_lines("sys/kernel/random/boot_id")[0]
    started = time.monotonic()
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    pve = available("pvesh")
    nvidia = available("nvidia-smi")
    amd_devices = [card / "device" for card in Path("/sys/class/drm").glob("card*")
                   if re.fullmatch(r"card[0-9]+", card.name) and (card / "device/driver").resolve().name == "amdgpu"]
    sections = {
        "host": (lambda: host_metrics(previous, boot_id), True),
        "filesystems": (filesystems, True),
        "temperatures": (temperatures, Path("/sys/class/hwmon").is_dir()),
        "gpus": (lambda: gpus(nvidia, amd_devices), nvidia or bool(amd_devices)),
        "smart": (smart, available("smartctl")),
        "systemd": (systemd, available("systemctl") and Path("/run/systemd/system").is_dir()),
        "docker": (docker, available("docker") and Path("/run/docker.sock").is_socket()),
        "pve_storage": (lambda: pve_storage(node), pve),
        "pve_guests": (lambda: pve_guests(node), pve),
        "pve_details": (lambda: pve_details(node, previous, time.time()), pve),
    }
    with ThreadPoolExecutor(max_workers=len(sections)) as pool:
        results = dict(zip(sections, pool.map(sample_section, sections.values())))
    return {"schema_version": SCHEMA_VERSION, "hostname": node, "boot_id": boot_id,
            "sampled_at": stamp, "duration_seconds": round(time.monotonic() - started, 3), **results}


def read_previous(path):
    try:
        previous = json.loads(path.read_text())
        if isinstance(previous, dict) and previous.get("schema_version") == SCHEMA_VERSION:
            return previous
    except (OSError, ValueError):
        pass
    return {}


def write_snapshot(path, payload):
    fd, temp_path = tempfile.mkstemp(prefix=".snapshot-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(payload)
        os.replace(temp_path, path)
    finally:
        Path(temp_path).unlink(missing_ok=True)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def hub_credentials(config):
    settings = json.loads(config.read_text())
    origin, token, agent = (settings[key] for key in ("url", "token", "agent"))
    url = urllib.parse.urlsplit(origin)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.query or url.fragment or url.path not in ("", "/")):
        raise ValueError("use the HTTPS origin of the Syndex hub")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,62}", agent) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise ValueError("invalid agent credential")
    return origin.rstrip("/"), {
        "Authorization": "Bearer " + token, "X-Syndex-Agent": agent, "Content-Type": "application/json",
    }


def send_metrics(config, payload):
    origin, headers = hub_credentials(config)
    request = urllib.request.Request(origin + "/api/metrics/ingest", payload.encode(), headers)
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=8) as response:
        if response.status != 202:
            raise ValueError(f"Syndex returned HTTP {response.status}")


def reporting_bind_mounts():
    if not available("docker"):
        return {}
    containers = [ident for ident in run("docker", "ps", "-q", timeout=4).splitlines()
                  if re.fullmatch(r"[a-f0-9]{12,64}", ident)]
    if not containers:
        return {}
    output = run("docker", "inspect", "--type", "container", "--format", "{{json .Name}} {{json .Mounts}}",
                 *containers[:128], timeout=6)
    mounts = {}
    for line in output.splitlines():
        name, _, data = line.partition(" ")
        mounts[json.loads(name).removeprefix("/")] = [
            mount["Source"] for mount in json.loads(data) or []
            if mount.get("Type") == "bind" and isinstance(mount.get("Source"), str)
        ]
    return mounts


def send_config_reports(config, policy):
    from syndex_reporting import MAX_BODY, collect_changes, discover_catalogue

    origin, headers = hub_credentials(config)
    candidates, associations = discover_catalogue(policy, reporting_bind_mounts) if policy.exists() else ({}, {})
    opener = urllib.request.build_opener(NoRedirect())

    def exchange(reports=None):
        body = {"candidates": candidates}
        if associations:
            body["associations"] = associations
        if reports:
            body["reports"] = reports
        payload = json.dumps(body, separators=(",", ":")).encode()
        if len(payload) > MAX_BODY:
            raise ValueError("configuration catalogue exceeds reporting limit")
        request = urllib.request.Request(origin + "/api/reporting/client", payload, headers)
        with opener.open(request, timeout=5) as response:
            return json.loads(response.read(MAX_BODY))

    plan = exchange()["files"]
    for offset in range(0, len(plan), 32):
        changes = collect_changes(candidates, plan[offset:offset + 32])
        if changes:
            exchange(changes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", type=Path, help="atomically replace a snapshot file; default: print a live sample")
    parser.add_argument("--read", action="store_true", help="print the current systemd-managed snapshot")
    args = parser.parse_args()
    if args.read and args.write:
        parser.error("--read and --write are mutually exclusive")
    if args.read:
        try:
            print(SNAPSHOT.read_text(), end="")
        except OSError as exc:
            parser.exit(1, f"snapshot unavailable: {exc.strerror}\n")
        return 0
    data = collect(read_previous(args.write or SNAPSHOT))
    payload = json.dumps(data, allow_nan=False, separators=(",", ":")) + "\n"
    if args.write:
        write_snapshot(args.write, payload)
        if args.write == SNAPSHOT and METRICS_CONFIG.exists():
            try:
                send_metrics(METRICS_CONFIG, payload)
            except urllib.error.HTTPError as error:
                parser.exit(1, f"metrics delivery failed: Syndex returned HTTP {error.code}\n")
            except (OSError, ValueError, TypeError, KeyError) as error:
                parser.exit(1, f"metrics delivery failed ({type(error).__name__})\n")
            # Preserve the old metrics-only protocol until the owner opts in on this host.
            reporting_marker = SNAPSHOT.with_name("reporting-enabled")
            if REPORTING_POLICY.exists() or reporting_marker.exists():
                try:
                    if REPORTING_POLICY.exists():
                        reporting_marker.touch()
                    send_config_reports(METRICS_CONFIG, REPORTING_POLICY)
                    if not REPORTING_POLICY.exists():
                        reporting_marker.unlink(missing_ok=True)
                except (OSError, ValueError, TypeError, KeyError, ImportError, subprocess.SubprocessError) as error:
                    print(f"configuration reporting failed ({type(error).__name__})", file=sys.stderr)
    else:
        print(payload, end="")
    return int(data["host"]["status"] != "ok")


if __name__ == "__main__":
    raise SystemExit(main())
