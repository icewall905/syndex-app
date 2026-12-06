#!/usr/bin/env python3
"""Push workflows to n8n over REST: create on the first push, update after that (keeps the active flag, no restart).

  tools/push_workflow.py FILE.json [FILE.json ...] [--dry] [--diff]
  tools/push_workflow.py --core [--compose] [--dry] [--diff]  core workflows in dependency order
  tools/push_workflow.py --all [--compose]            all workflows, including optional and retired integrations
  tools/push_workflow.py --register [--compose]       point lab_agent rows at the pushed workflows

Registration uses db.ssh for a split install. --compose uses the Postgres service from deploy/docker-compose.yml.

FILE is n8n/generated/<name>.json (builders) or n8n/workflows/<name>.json (no builder); a site/n8n/live/ copy also
works. @@wf:name@@ / @@cred:key@@ placeholders are filled in from site/n8n/ids.json; a workflow n8n does not have
yet (no id there, none by that name in n8n) is created and its id recorded. @@secret:name@@ comes from
site/n8n/secrets.json. Every Code node's jsCode is syntax-checked with node --check first.
--dry checks and resolves only; --diff also prints whether the result differs from what runs in n8n now.
The n8n API key is read from ~/.n8n-api-key; the n8n address from syndex.toml [n8n] url."""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])
import json, os, re, shlex, subprocess, sys, tempfile, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "archive", "n8n")]
import n8nids  # noqa: E402
from siteconf import get  # noqa: E402
from wazuh_restart import build_restart_support  # noqa: E402

SECRET_RX = re.compile(r"@@secret:([a-z0-9-]+)@@")
WAZUH_NODES = {"Attach CVE research", "Request plan approval", "Record repair outcome", "Claim Due Snooze"}


def api(method, path, body=None):
    key_file = os.environ.get("N8N_API_KEY_FILE") or os.path.expanduser("~/.n8n-api-key")
    with open(key_file) as f:
        key = f.read().strip()
    req = urllib.request.Request(get("n8n.url").rstrip("/") + "/api/v1" + path,
                                 json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"X-N8N-API-KEY": key, "Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req))


def find_by_name(name):
    cursor = None
    while True:
        q = {"limit": 250, **({"cursor": cursor} if cursor else {})}
        d = api("GET", "/workflows?" + urllib.parse.urlencode(q))
        for w in d.get("data", []):
            if w["name"] == name:
                return w["id"]
        cursor = d.get("nextCursor")
        if not cursor:
            return None


def source(name):
    for d in ("archive/n8n/generated", "archive/n8n/workflows"):
        p = os.path.join(ROOT, d, name + ".json")
        if os.path.exists(p):
            return p
    sys.exit(f"no n8n/generated/{name}.json or n8n/workflows/{name}.json")


TEXT_RX = re.compile(r"@@text:([a-z0-9_]+)@@")


def site_text(name):
    """@@text:name@@ = prompt text about this installation: site/n8n/text/<name>.txt, else the generic n8n/text/ copy."""
    for d in (os.path.join(os.path.dirname(n8nids.ids_path()), "text"), os.path.join(ROOT, "archive", "n8n", "text")):
        p = os.path.join(d, name + ".txt")
        if os.path.exists(p):
            return open(p, encoding="utf-8").read().rstrip("\n")
    sys.exit(f"no n8n/text/{name}.txt")


def site_mapper():
    """Builders and published workflows carry the example config's values (prompts naming the database, hub,
    jumphost ...). Map each example value to this installation's value for the same key, boundary-safe like
    tools/sitevals.py. A no-op when the config is the example (or already rendered by sitevals)."""
    import tomllib
    import siteconf
    import sitevals
    ex = tomllib.load(open(os.path.join(ROOT, "site.example", "syndex.toml"), "rb"))
    seen = {}                                           # example value -> {installation value: times}

    def add(e, a):
        seen.setdefault(e, {})
        seen[e][a] = seen[e].get(a, 0) + 1

    def walk(e, a):
        if isinstance(e, dict) and isinstance(a, dict):
            for k in e:
                if k in a:
                    walk(e[k], a[k])
        elif isinstance(e, list) and isinstance(a, list) and len(e) == len(a):
            for x, y in zip(e, a):
                walk(x, y)
        elif isinstance(e, str) and isinstance(a, str) and len(e) >= 4:   # e == a counts too: a vote to keep it
            add(e, a)
            if "@" in e and "@" in a:                       # root@192.0.2.1 -> its bare address too
                add(e.rsplit("@", 1)[1], a.rsplit("@", 1)[1])
    walk(ex, siteconf.conf())
    # one example value can stand for several hosts (192.0.2.7 is a node and a health source): take the usual one
    pairs = {e: a for e, a in ((e, max(c, key=c.get)) for e, c in seen.items()) if a != e}
    return sitevals._compile([("token" if re.fullmatch(r"[A-Za-z][\w-]*", e) else "text", e, a)
                              for e, a in pairs.items()]) if pairs else (lambda t: t)


def check_code(wf):
    for n in wf["nodes"]:
        code = n.get("parameters", {}).get("jsCode")
        if code:
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as t:
                t.write("(async function(){\n" + code + "\n})"); tp = t.name
            r = subprocess.run(["node", "--check", tp], capture_output=True, text=True); os.unlink(tp)
            if r.returncode:
                sys.exit(f"jsCode syntax error in node {n['name']!r}:\n{r.stderr}")


def push(path, ids, dry, diff, forced_id=None):
    text = open(path).read()
    if "<redacted>" in text:
        sys.exit(f"{path} has <redacted> secrets (masked by pull.sh); use @@secret:name@@ + site/n8n/secrets.json")
    wf = json.loads(text)
    own = n8nids.WF_RX.fullmatch(wf.get("id", "") or "")
    name = own.group(1) if own else os.path.basename(path)[:-5]
    if name == "wazuh-alert-agent":
        if not WAZUH_NODES.issubset(n["name"] for n in wf["nodes"]):
            sys.exit("Wazuh workflow is missing mitigation or patch recheck nodes; publish the live copy (tools/sanitize_workflow.py --live).")
        build_restart_support(wf)
    literal = wf.get("id") if wf.get("id") and not own else None      # a live copy carries its real id
    wid = forced_id or ids["workflows"].get(name) or literal
    if not wid and not dry:
        wid = find_by_name(wf["name"])
    if wid:
        ids["workflows"][name] = wid
    wf, missing = n8nids.resolve(wf, ids)
    missing.discard(f"wf:{name}")
    missing_creds = sorted(m[5:] for m in missing if m.startswith("cred:"))
    if missing_creds:
        sys.exit(f"{path}: credentials missing from site/n8n/ids.json: "
                 + ", ".join(f"{key} ({n8nids.CREDS[key][0]})" for key in missing_creds)
                 + "\n  create them in n8n and add {\"id\": ..., \"name\": ...} under credentials (docs/SETUP.md)")
    if missing:
        sys.exit(f"{path}: push these first, they are not in n8n yet: {', '.join(m[3:] for m in sorted(missing))}")
    secrets_p = os.path.join(os.path.dirname(n8nids.ids_path()), "secrets.json")
    secrets = json.load(open(secrets_p)) if os.path.exists(secrets_p) else {}
    body_text = site_mapper()(json.dumps({k: wf[k] for k in ("name", "nodes", "connections", "settings") if k in wf}))
    lost = sorted(set(SECRET_RX.findall(body_text)) - set(secrets))
    if lost and not dry:
        sys.exit(f"{path}: add {', '.join(lost)} to {secrets_p}")
    for k in lost:
        print(f"  note: {k} not in {secrets_p}; needed to push for real")
        secrets[k] = ""
    body_text = TEXT_RX.sub(lambda m: json.dumps(site_text(m.group(1)))[1:-1], body_text)
    body = json.loads(SECRET_RX.sub(lambda m: json.dumps(secrets[m.group(1)])[1:-1], body_text))
    # Agents may reach MCP over a different network than the browser.
    for node in body["nodes"]:
        endpoint = node.get("parameters", {}).get("endpointUrl")
        if not endpoint:
            continue
        endpoint_keys = {
            "Syndex MCP": "n8n.syndex_mcp_url",
            "Syndex MCP (read)": "n8n.syndex_mcp_url",
            "Syndex wiki": "n8n.syndex_mcp_url",
            "Gateway web": "n8n.gateway_mcp_url",
        }
        key = endpoint_keys.get(node["name"])
        if key and (override := get(key, "")):
            node["parameters"]["endpointUrl"] = override + (endpoint[endpoint.index("?"):] if "?" in endpoint else "")
    body.setdefault("settings", {})
    check_code(body)
    if diff and wid:
        live = api("GET", f"/workflows/{wid}")
        same = all(json.dumps(live.get(k), sort_keys=True) == json.dumps(body.get(k), sort_keys=True)
                   for k in ("nodes", "connections"))
        print(f"{'same' if same else 'DIFFERS'}: {body['name']} ({wid}) vs n8n")
        if not same:   # name the nodes that differ and the first differing value
            mine, theirs = {n["name"]: n for n in body["nodes"]}, {n["name"]: n for n in live.get("nodes") or []}
            for n in sorted(mine.keys() | theirs.keys()):
                a, b = mine.get(n), theirs.get(n)
                if json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True):
                    continue
                if a is None or b is None:
                    print(f"  node {n}: only {'in n8n' if a is None else 'here'}")
                    continue
                for k in sorted(a.keys() | b.keys()):
                    x, y = json.dumps(a.get(k), sort_keys=True), json.dumps(b.get(k), sort_keys=True)
                    if x != y:
                        i = next((i for i in range(min(len(x), len(y))) if x[i] != y[i]), min(len(x), len(y)))
                        print(f"  node {n}.{k}: here …{x[max(0, i - 60):i + 80]}… | n8n …{y[max(0, i - 60):i + 80]}…")
            if json.dumps(live.get("connections"), sort_keys=True) != json.dumps(body.get("connections"), sort_keys=True):
                print("  connections differ")
    if dry:
        print(f"ok: {body['name']} -> {wid or 'new'} ({len(body['nodes'])} nodes), not pushed")
        return name
    if wid:
        d = api("PUT", f"/workflows/{wid}", body)
        n8nids.save_ids(ids)
        print(f"pushed {d['name']} ({wid}) active={d.get('active')}")
    else:
        d = api("POST", "/workflows", body)
        ids["workflows"][name] = d["id"]
        n8nids.save_ids(ids)
        print(f"created {d['name']} ({d['id']}); recorded in site/n8n/ids.json. Activate it in n8n when ready.")


def register(ids, compose=False):
    rows = [(slug, ids["workflows"][wf]) for wf, slug in n8nids.AGENT_SLUGS.items() if wf in ids["workflows"]]
    if not rows:
        sys.exit("No workflow IDs to register. Import workflows first.")

    def literal(value):
        return "'" + str(value).replace("'", "''") + "'"

    sql = "BEGIN;\nSET LOCAL standard_conforming_strings = on;\n" + "".join(
        f"UPDATE lab_agent SET workflow_id = {literal(wid)} WHERE slug = {literal(slug)} "
        f"AND workflow_id IS DISTINCT FROM {literal(wid)};\n"
        for slug, wid in rows
    ) + "COMMIT;\n"
    if compose:
        command = [
            "docker", "compose", "exec", "-T", "postgres", "sh", "-ec",
            'exec psql -X -v ON_ERROR_STOP=1 -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"',
        ]
        subprocess.run(command, cwd=os.path.join(ROOT, "deploy"), input=sql, text=True, check=True)
    else:
        psql = "psql -d " + shlex.quote(get("db.name")) + " -X -v ON_ERROR_STOP=1 -q"
        subprocess.run(["ssh", get("db.ssh"), "su - postgres -c " + shlex.quote(psql)],
                       input=sql, text=True, check=True)
    print(f"lab_agent: {len(rows)} agents point at their workflows")


def main(argv):
    import argparse

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    select = parser.add_mutually_exclusive_group()
    select.add_argument("--core", action="store_true")
    select.add_argument("--all", action="store_true")
    select.add_argument("--register", action="store_true")
    parser.add_argument("--compose", action="store_true")
    parser.add_argument("--dry", action="store_true")
    parser.add_argument("--diff", action="store_true")
    parser.add_argument("--id")
    parser.add_argument("files", nargs="*")
    args = parser.parse_args(argv)
    dry = args.dry or args.diff
    if args.files and (args.core or args.all or args.register):
        parser.error("provide workflow files or select a workflow group")
    if args.register:
        if dry or args.id:
            parser.error("--register does not accept --dry, --diff or --id")
        return register(n8nids.load_ids(), args.compose)
    names = n8nids.CORE_WORKFLOWS if args.core else n8nids.WORKFLOWS if args.all else []
    files = [source(name) for name in names] if names else args.files
    if not files:
        parser.error("supply workflow files, --core or --all")
    if args.id and len(files) != 1:
        parser.error("--id requires exactly one workflow")

    ids = n8nids.load_ids()
    for path in files:
        name = push(path, ids, dry, args.diff, args.id)
        if dry and not args.diff:
            # Simulate the IDs assigned by an import. These never reach disk or n8n.
            ids["workflows"].setdefault(name, f"dry-run-{name}")
    if names and not dry:
        register(ids, args.compose)


if __name__ == "__main__":
    main(sys.argv[1:])
