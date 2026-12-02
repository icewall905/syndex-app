#!/usr/bin/env python3
"""Convert Ansible, Proxmox, and host observations to an atomic CMDB import."""

import argparse
from collections import defaultdict
import ipaddress
import json
from pathlib import Path


def inventory(group, data, parents, hosts):
    if not isinstance(data, dict):
        return
    lineage = [*parents, group] if group != "all" else parents
    for name, options in (data.get("hosts") or {}).items():
        address = (options or {}).get("ansible_host")
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            continue
        hosts[(str(name).lower(), address)].update(lineage)
    for name, child in (data.get("children") or {}).items():
        inventory(name, child, lineage, hosts)


def literal(records):
    return "'" + json.dumps(records).replace("'", "''") + "'::jsonb"


def declared(path):
    import yaml

    data = yaml.safe_load(path.read_text())
    hosts = defaultdict(set)
    inventory("all", data["all"], [], hosts)
    if not hosts:
        raise ValueError("no hosts with an explicit IP address found")
    snapshot = [
        {"name": name, "address": address, "groups": sorted(groups)}
        for (name, address), groups in sorted(hosts.items())
    ]
    return f"""DELETE FROM lab_cmdb_declared_host;
INSERT INTO lab_cmdb_declared_host (name, address, groups)
SELECT name, address, groups FROM jsonb_to_recordset({literal(snapshot)})
AS x(name text, address text, groups text[]);"""


def guests(path):
    data = json.loads(path.read_text())
    hosts = {n["node"]: str(ipaddress.ip_address(n["ip"])) for n in data["nodes"]}
    rows = [
        {
            "host": hosts[g["node"]], "node": g["node"], "vmid": g["vmid"],
            "kind": g["type"], "name": g.get("name") or f"Guest {g['vmid']}", "status": g["status"],
        }
        for g in data["guests"]
        if g["node"] in hosts
    ]
    if not hosts:
        raise ValueError("no Proxmox nodes in the snapshot")
    return f"""DELETE FROM lab_cmdb_guest WHERE host IN (
  SELECT jsonb_array_elements_text({literal(sorted(set(hosts.values())))})
);
INSERT INTO lab_cmdb_guest (host, node, vmid, kind, name, status)
SELECT host, node, vmid, kind, name, status FROM jsonb_to_recordset({literal(rows)})
AS x(host text, node text, vmid int, kind text, name text, status text);"""


def services(path):
    data = json.loads(path.read_text())
    probes, checked_kinds, observations = [], [], {}
    for entry in data["hosts"]:
        host = str(ipaddress.ip_address(entry["host"]))
        reached = entry["ok"] is True
        probes.append({"host": host, "reached": reached})
        if reached:
            checked_kinds.extend(
                {"host": host, "kind": kind}
                for kind, result in (entry.get("checks") or {}).items()
                if result in ("ok", "not-installed")
            )
            for item in entry["services"]:
                service = item["name"].lower()
                kind = item["kind"]
                if kind == "systemd":
                    service = service.removesuffix(".service")
                observations[(host, service, kind)] = {
                    "host": host, "service": service, "kind": kind, "state": item["status"],
                    "metadata": {out: str(item[key])[:300] for key, out in
                                 (("project", "compose_project"), ("compose_service", "compose_service"),
                                  ("ports", "ports"), ("image", "image"), ("status_text", "status_text"))
                                 if item.get(key)},
                }
    if not probes:
        raise ValueError("no probed hosts in the snapshot")
    return f"""INSERT INTO lab_cmdb_probe (host, reached)
SELECT host, reached FROM jsonb_to_recordset({literal(probes)}) AS x(host text, reached boolean)
ON CONFLICT (host) DO UPDATE SET reached = EXCLUDED.reached, checked_at = now();
DELETE FROM lab_cmdb_observed_service s USING jsonb_to_recordset({literal(checked_kinds)}) AS x(host text, kind text)
WHERE s.host = x.host AND s.kind = x.kind;
INSERT INTO lab_cmdb_observed_service (host, service, kind, state, metadata)
SELECT host, service, kind, state, metadata FROM jsonb_to_recordset({literal(list(observations.values()))})
AS x(host text, service text, kind text, state text, metadata jsonb)
ON CONFLICT (host, service, kind) DO UPDATE SET state = EXCLUDED.state, metadata = EXCLUDED.metadata, observed_at = now();"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ansible", type=Path)
    parser.add_argument("--proxmox", type=Path)
    parser.add_argument("--services", type=Path)
    args = parser.parse_args()
    try:
        statements = [load(path) for path, load in (
            (args.ansible, declared), (args.proxmox, guests), (args.services, services)
        ) if path is not None]
        if not statements:
            parser.error("specify at least one input snapshot")
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    print("BEGIN;")
    print("\n".join(statements))
    print("COMMIT;")


if __name__ == "__main__":
    main()
