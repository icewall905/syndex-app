#!/usr/bin/env python3
"""Self-test for the CMDB topology discovery and blast-radius semantics.

Fixtures run in a transaction that is rolled back, so nothing in the CMDB changes.
Each scenario is one psql session (BEGIN ... ROLLBACK) and returns a single JSON row.

  python3 tools/topology_selftest.py
"""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])

import argparse
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from siteconf import get  # noqa: E402

# Fixtures: [selftest] in the site config, entities that exist in your CMDB
DB = get("db.ssh")
DB_NAME = get("db.name")
NODE = get("selftest.node")                  # a Proxmox node
OTHER_NODE = get("selftest.other_node")      # another node the guest is moved to (rolled back)
OTHER_NODE_ADDR = OTHER_NODE.split(":", 1)[1]
GUEST = get("selftest.guest")                # a VM on NODE, verified by NIC MAC, that is itself a docker host
GUEST_VMID = int(get("selftest.guest_vmid"))
docker_host = get("selftest.docker_host")     # the server GUEST resolves to
SAB = get("selftest.service")                # a container on docker_host
OTHER_SERVICE = get("selftest.other_service")  # another container there (dependency-cycle fixture)


def psql(script, last_json=True):
    command = f"su - postgres -c 'psql -d {DB_NAME} -X -v ON_ERROR_STOP=1 -q -A -t -F \"$(printf \"\\t\")\" -f -'"
    done = subprocess.run(["ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "BatchMode=yes",
                           DB, command], input=script, capture_output=True, text=True, timeout=180)
    if done.returncode != 0:
        raise RuntimeError(done.stderr.strip()[:500])
    lines = [line for line in done.stdout.splitlines() if line.strip()]
    if not last_json:
        return lines
    for line in reversed(lines):
        if line.startswith("{"):
            return json.loads(line)
    return lines[-1] if lines else None


def blast_json(root, extra=""):
    return f"lab_cmdb_blast('{{\"root\":\"{root}\"{extra}}}'::jsonb)"


def items_has(blast_expr, entity):
    return f"""(SELECT count(*) FROM jsonb_array_elements(({blast_expr})->'items') i
                 WHERE i->>'entity' = '{entity}')"""


def check(name, condition, detail=""):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}" + (f" — {detail}" if detail and not condition else ""))
    return bool(condition)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    results = []

    print(f"== current topology: Proxmox node {NODE}")
    data = psql(f"""
      SELECT json_build_object(
        'summary', ({blast_json(NODE, ',\"depth\":6')})->'summary',
        'path', (SELECT i->'path' FROM jsonb_array_elements(({blast_json(NODE, ',\"depth\":6')})->'items') i
                  WHERE i->>'entity' = '{SAB}'),
        'endpoints', (SELECT count(*) FROM jsonb_array_elements(({blast_json(NODE, ',\"depth\":6')})->'items') i
                       WHERE (i->'label'->>'port') IS NOT NULL),
        'stopped', (SELECT count(*) FROM jsonb_array_elements(({blast_json(NODE, ',\"depth\":6')})->'items') i
                     WHERE i->>'severity' = 'not_running' AND i->'label'->>'type' = 'guest')
      );""")
    summary, path = data["summary"], data["path"] or []
    vias = [hop.get("via") for hop in path]
    conf = [hop["edge"]["confidence"] for hop in path if hop.get("edge")]
    results.append(check("blast radius returns a summary", summary["total"] > 100, json.dumps(summary)))
    results.append(check("host -> guest -> host -> container chain",
                         vias[:4] == ["root", "hosted_on", "resolves_to", "runs_on"], f"vias {vias[:5]}"))
    results.append(check("the container is reached through its guest", bool(path) and path[1]["key"] == GUEST,
                         f"{[hop.get('key') for hop in path][:3]}"))
    results.append(check("every hop on the path is verified", bool(conf) and all(c == "verified" for c in conf), str(conf)))
    results.append(check("checked endpoints appear in the impact list", data["endpoints"] > 50, str(data["endpoints"])))
    results.append(check("stopped guests are labelled not_running", data["stopped"] > 10, str(data["stopped"])))

    print("== migrated guest (rolled back)")
    past = "lab_cmdb_blast(jsonb_build_object('root','%s','at',(now() - interval '1 minute')::text))" % NODE
    data = psql(f"""
      BEGIN;
      SELECT lab_cmdb_rel_import('{{"source":"proxmox-guest","complete":true,"scope":["{OTHER_NODE}"],"scope_side":"parent",
        "edges":[{{"child":"{GUEST}","parent":"{OTHER_NODE}","kind":"hosted_on",
                  "evidence":{{"node":"{OTHER_NODE_ADDR}","vmid":{GUEST_VMID},"guest_kind":"qemu"}}}}]}}'::jsonb) AS import;
      SELECT json_build_object(
        'moved', (SELECT count(*) FROM lab_cmdb_relation WHERE child='{GUEST}' AND kind='hosted_on' AND state='historical'),
        'current', (SELECT parent FROM lab_cmdb_relation WHERE child='{GUEST}' AND kind='hosted_on' AND state='current'),
        'old_blast_has', {items_has(blast_json(NODE), docker_host)},
        'new_blast_has', {items_has(blast_json(OTHER_NODE), GUEST)},
        'past_topology', ({past})->'summary'->>'topology',
        'past_has_docker_host', {items_has(past, docker_host)}
      );
      ROLLBACK;""")
    results.append(check("the move is recorded once", data["moved"] == 1, str(data["moved"])))
    results.append(check("old placement kept as history, new one current",
                         data["current"] == OTHER_NODE, str(data["current"])))
    results.append(check("current blast no longer includes the moved guest", data["old_blast_has"] == 0, str(data["old_blast_has"])))
    results.append(check("the new host's blast includes the moved guest", data["new_blast_has"] == 1, str(data["new_blast_has"])))
    results.append(check("a historical incident still reflects the old placement",
                         data["past_topology"] == "as_of" and data["past_has_docker_host"] == 1,
                         f"{data['past_topology']}/{data['past_has_docker_host']}"))
    after = psql(f"SELECT parent FROM lab_cmdb_relation WHERE child='{GUEST}' AND kind='hosted_on' AND state='current';",
                 last_json=False)
    results.append(check("rollback restores the verified placement", bool(after) and after[0] == NODE, str(after)))

    print("== stale evidence (rolled back)")
    data = psql(f"""
      BEGIN;
      UPDATE lab_cmdb_relation SET last_seen = now() - interval '3 days'
       WHERE child = '{SAB}' OR parent = '{SAB}';
      SELECT json_build_object('severity', (SELECT i->>'severity' FROM jsonb_array_elements(
               ({blast_json(NODE)})->'items') i WHERE i->>'entity' = '{SAB}'));
      ROLLBACK;""")
    results.append(check("stale evidence falls back to unknown", data["severity"] == "unknown", str(data["severity"])))

    print("== dependency cycle (rolled back)")
    data = psql(f"""
      BEGIN;
      INSERT INTO lab_cmdb_relation (child,parent,kind,source,evidence)
      VALUES ('{SAB}','{OTHER_SERVICE}','depends_on','selftest','{{"fixture":true}}'),
             ('{OTHER_SERVICE}','{SAB}','depends_on','selftest','{{"fixture":true}}');
      SELECT json_build_object('items', (SELECT count(*) FROM jsonb_array_elements(
               ({blast_json(SAB, ',"mode":"service"')})->'items') i WHERE i->>'entity' = '{OTHER_SERVICE}'));
      ROLLBACK;""")
    results.append(check("a dependency cycle terminates and lists the node once", data["items"] == 1, str(data["items"])))

    print("== redundancy, shared proxy and storage")
    data = psql("""
      SELECT json_build_object(
        'multi_backend', (SELECT count(*) FROM lab_cmdb_relation WHERE kind='exposed_by' AND (evidence->>'servers')::int > 1),
        'same_machine_optional', (SELECT count(*) FROM lab_cmdb_relation WHERE kind='exposed_by'
                                   AND (evidence->>'servers')::int > 1 AND requirement='optional' AND (evidence->>'distinct_targets')::int = 1),
        'optional_routes', (SELECT count(*) FROM lab_cmdb_relation WHERE kind='exposed_by' AND requirement='optional'),
        'shared_backend', (SELECT max(c) FROM (SELECT count(*) c FROM lab_cmdb_relation WHERE kind='exposed_by'
                            GROUP BY parent) t),
        'datastores', (SELECT count(*) FROM lab_cmdb_relation WHERE kind='uses_storage'),
        'guests_on_datastore', (SELECT max(c) FROM (SELECT count(*) c FROM lab_cmdb_relation
                                 WHERE kind='uses_storage' GROUP BY parent) t)
      );""")
    results.append(check("multi-backend routes are analysed", data["multi_backend"] > 0, str(data["multi_backend"])))
    results.append(check("two addresses of one machine are not called failover", data["same_machine_optional"] == 0,
                         str(data["same_machine_optional"])))
    results.append(check("shared proxy backends are visible", data["shared_backend"] > 1, str(data["shared_backend"])))
    results.append(check("guest datastore edges are recorded", data["datastores"] > 50, str(data["datastores"])))
    results.append(check("a datastore is shared by several guests", data["guests_on_datastore"] > 1,
                         str(data["guests_on_datastore"])))

    print("== refresh bookkeeping")
    data = psql("""
      SELECT json_build_object(
        'refreshes', (SELECT count(*) FROM lab_cmdb_refresh),
        'zero_change', (SELECT count(*) FROM lab_cmdb_refresh r
                         WHERE r.status IN ('ok','partial') AND (SELECT coalesce(sum((r.summary->>s)::int),0)
                           FROM unnest(ARRAY['added','moved','retired','updated']) s) = 0),
        'unchanged_edges', (SELECT max((summary->>'unchanged')::int) FROM lab_cmdb_refresh),
        'sources_last', (SELECT max(c) FROM (SELECT count(*) c FROM lab_cmdb_refresh_source
                          GROUP BY refresh_id) t),
        'failed_sources', (SELECT count(*) FROM lab_cmdb_refresh_source WHERE status = 'failed'),
        'fresh_edges', (SELECT count(*) FROM lab_cmdb_relation WHERE state='current' AND last_seen > now() - interval '26 hours'),
        'stale_edges', (SELECT count(*) FROM lab_cmdb_relation WHERE state='current' AND last_seen <= now() - interval '26 hours')
      );""")
    results.append(check("a fully unchanged refresh recorded zero changes", data["zero_change"] > 0, str(data)))
    results.append(check("each source records its own status", data["sources_last"] >= 5, str(data["sources_last"])))
    results.append(check("edges are fresh after a successful refresh", data["fresh_edges"] > 2000, str(data["fresh_edges"])))

    print("== gaps")
    data = psql("""
      SELECT json_build_object(
        'total', (SELECT count(*) FROM lab_cmdb_relation_gap),
        'open', (SELECT count(*) FROM lab_cmdb_relation_gap WHERE status = 'open'),
        'top', (SELECT json_agg(json_build_object('subject', subject, 'reason', reason, 'weight', weight))
                  FROM (SELECT * FROM lab_cmdb_relation_gap ORDER BY weight DESC LIMIT 3) t),
        'with_discovery', (SELECT count(*) FROM jsonb_array_elements(lab_cmdb_gap_list()->'gaps') g
                            WHERE g->'discovery'->>'action' = 'cmdb_discover')
      );""")
    results.append(check("gaps are recorded with priority", data["total"] > 0, str(data["total"])))
    results.append(check("every open gap carries a discovery prefill", data["with_discovery"] == data["open"], str(data["with_discovery"])))

    print(f"\n{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
