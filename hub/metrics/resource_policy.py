"""Generate sustained resource alerts and private per-series policy overrides."""

import argparse
import json
import re
import tomllib

GUEST_RUNNING = " and on(agent,vmid,type) (syndex_probe_pve_guest_running == 1)"
HARDWARE_EXCLUDED = " unless on(agent) syndex_resource:HardwareExcluded"
HARDWARE_ALERTS = {"HostTemperature", "GpuTemperature", "DriveTemperature"}
POLICIES = {
    "HostCpu": ("syndex_probe_cpu_used_percent{cpu=\"cpu\"}", (98, 93), {"agent"}),
    "HostMemory": (
        "100 * (1 - syndex_probe_memory_available_bytes / (syndex_probe_memory_total_bytes > 0))",
        (95, 90), {"agent"},
    ),
    "GuestCpu": ("100 * syndex_probe_pve_guest_cpu" + GUEST_RUNNING, (98, 93), {"agent", "vmid", "type"}),
    "GuestMemory": (
        # On QEMU, Proxmox falls back to the hypervisor process RSS when it
        # has no guest memory stats. That value can exceed the guest's RAM.
        ('100 * (syndex_probe_pve_guest_mem{type="lxc"} or '
         '(syndex_probe_pve_guest_mem{type="qemu"} != syndex_probe_pve_guest_memhost{type="qemu"})) '
         '/ (syndex_probe_pve_guest_maxmem > 0)' + GUEST_RUNNING),
        (95, 90), {"agent", "vmid", "type"},
    ),
    "GuestFilesystemCapacity": (
        ("(syndex_probe_pve_guest_filesystem_used_percent or "
         "(100 * syndex_probe_pve_guest_disk{type=\"lxc\"} / (syndex_probe_pve_guest_maxdisk > 0)))"
         + GUEST_RUNNING),
        (90, 85), {"agent", "vmid", "type", "mount"},
    ),
    "FilesystemCapacity": (
        'syndex_probe_filesystem_used_percent{type!~"squashfs|iso9660|erofs|overlay|vfat"}',
        (92, 87), {"agent", "mount"},
    ),
    "ProxmoxDatastoreCapacity": ("syndex_probe_pve_storage_used_percent", (92, 87), {"agent", "storage"}),
    "HostTemperature": (
        'syndex_probe_sensor_celsius unless syndex_probe_sensor_celsius'
        '{chip="nct6799",label="AUXTIN5",id=~".*/nct6775[.]656:temp9"}',
        (90, 85), {"agent", "id", "chip", "label"},
    ),
    "GpuTemperature": ("syndex_probe_gpu_temperature_c", (90, 90), {"agent", "vendor", "device", "name"}),
    "DriveTemperature": ("syndex_probe_smart_temperature_c", (65, 60), {"agent", "device"}),
}


def selector(labels):
    return "{" + ",".join(f"{key}={json.dumps(value)}" for key, value in labels.items()) + "}"


def generate(overrides, hardware_agents=None):
    rules = []
    if hardware_agents is not None:
        if not isinstance(hardware_agents, list) or any(
            not isinstance(agent, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,62}", agent)
            for agent in hardware_agents
        ):
            raise ValueError("hardware_agents must be a list of probe IDs")
        # A registered probe outside this list still reports its usual resource metrics.
        source = "syndex_probe_up"
        if hardware_agents:
            allowlist = "|".join(agent.replace(".", "[.]") for agent in sorted(set(hardware_agents)))
            source += "{agent!~" + json.dumps(allowlist) + "}"
        rules.append({"record": "syndex_resource:HardwareExcluded", "expr": source})
    for name, (source, defaults, allowed_labels) in POLICIES.items():
        if name in HARDWARE_ALERTS and hardware_agents is not None:
            source = f"({source})" + HARDWARE_EXCLUDED
        metric = "syndex_resource:" + name
        rules.append({"record": metric, "expr": source})
        branches = []
        exclusions = []
        entries = [item for item in overrides if item["alert"] == name]
        # An exact asset+device/mount/guest match takes precedence over a broad asset policy.
        entries.sort(key=lambda item: len(item["match"]), reverse=True)
        entries.append({"match": {}, "trigger": defaults[0], "clear": defaults[1]})
        for entry in entries:
            labels = entry["match"]
            if labels and (not labels.keys() <= allowed_labels or "agent" not in labels
                           or any(not isinstance(value, str) or not value for value in labels.values())):
                raise ValueError(f"{name}: override must match an agent and supported labels")
            match = selector(dict(sorted(labels.items())))
            series = metric + (match if labels else "")
            if not entry.get("mute", False):
                trigger, clear = entry["trigger"], entry["clear"]
                if not 0 <= clear <= trigger <= 150:
                    raise ValueError(f"{name}: invalid trigger/clear thresholds")
                firing = selector({"alertname": name, "alertstate": "firing", "syndex_resource": "true"})
                expr = (f"({series} >= {trigger}) or "
                        f"(({series} > {clear}) and ignoring(alertname, alertstate, syndex_resource) ALERTS{firing})")
                for excluded in exclusions:
                    expr = f"({expr}) unless ({metric}{excluded})"
                branches.append(f"({expr})")
            if labels:
                if match in exclusions:
                    raise ValueError(f"{name}: duplicate override {match}")
                exclusions.append(match)
        rules.append({"alert": name, "expr": " or ".join(branches), "for": "5m",
                      "labels": {"syndex_resource": "true"},
                      "annotations": {"syndex_policy": json.dumps(entries).replace("{{", r"\u007b\u007b")}})
    return {"name": "syndex-sustained-resources", "rules": rules}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site-policy")
    args = parser.parse_args()
    policy = {}
    if args.site_policy:
        with open(args.site_policy, "rb") as policy_file:
            policy = tomllib.load(policy_file)
    overrides = policy.get("override", [])
    for item in overrides:
        if item["alert"] not in POLICIES or not item["match"]:
            parser.error("each override needs a supported alert and nonempty label match")
    # JSON objects are also valid YAML. The base file remains usable on its own.
    print("  - " + json.dumps(generate(overrides, policy.get("hardware_agents"))))
