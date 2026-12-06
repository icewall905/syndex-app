#!/usr/bin/env python3
"""Syndex health checks: author, test and deploy the typed checks in site/health/checks/*.toml (see health/README.md).

  health.py validate                    parse every file; schema, duplicates, entity exists in the CMDB
  health.py test <entity|check-id|file> run checks now from here (http/tcp/tls/dns); --remote runs them on
                                        the worker host (needed for container/systemd: they use its read-only SSH key)
  health.py worklist [--limit N]        CIs without a real check, most important first (--json for raw)
  health.py status [STATUS]             live results of the deployed checks (down, error, degraded, ...)
  health.py sync                        validate, then make the deployed set equal to the files (tools/deploy.sh health);
                                        checks edited in the app stay as edited while their file still has the old version
  health.py edits [--write]             checks edited in the app; --write copies them into their files (then commit + sync)
"""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tomllib
import uuid
from urllib.parse import urlencode
from urllib.request import Request, urlopen

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import health_engine as he  # noqa: E402
from siteconf import get, lab_base  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CHECKS = ROOT / "site" / "health" / "checks"   # real checks: private site repo (README: Site data)
if not CHECKS.is_dir():
    CHECKS = ROOT / "health" / "examples"       # public checkout: the example host
WORKER = get("worker.ssh")
REMOTE_WORKER = "/usr/local/lib/agents-cmdb/cmdb_worker.py"
COLOR = sys.stdout.isatty()
PAINT = {"up": "32", "degraded": "33", "down": "31", "error": "35", "asleep": "36"}


def paint(status):
    return f"\033[{PAINT.get(status, '0')}m{status}\033[0m" if COLOR else status


# ------------------------------------------------------------------ hub access (same transport + token as cmdb_worker)

def _token():
    tok = os.environ.get("LAB_TOKEN")
    if tok:
        return tok
    path = ROOT / ".secrets" / "lab_token"
    if not path.exists():
        raise SystemExit(f"no hub token: set LAB_TOKEN or create {path}")
    return path.read_text().strip()


def _call(path, body=None):
    if os.environ.get("SYNDEX_LAB_HUB"):
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        req = Request(lab_base() + path, data=data,
                      headers={"X-Lab-Token": _token(), "Content-Type": "application/json"})
        with urlopen(req, timeout=30) as r:
            out = json.load(r)
    else:
        # A workstation uses the worker's source IP and keeps its token on the worker.
        code = """import json, os, sys
from urllib.request import Request, urlopen
path, body = json.load(sys.stdin)
url = os.environ["SYNDEX_LAB_HUB"].rstrip("/") + "/internal" + path
data = None if body is None else json.dumps(body).encode()
request = Request(url, data=data, headers={
    "X-Lab-Token": os.environ["LAB_TOKEN"], "Content-Type": "application/json"})
try:
    with urlopen(request, timeout=30) as response:
        sys.stdout.buffer.write(response.read())
except OSError as error:
    sys.exit(f"Worker could not reach the hub: {error}")
"""
        remote = "set -a && . /etc/agents-cmdb/worker.env && exec python3 -c " + shlex.quote(code)
        result = subprocess.run(["ssh", "-o", "BatchMode=yes", WORKER, remote],
                                input=json.dumps([path, body]), capture_output=True, text=True, timeout=45)
        if result.returncode:
            raise SystemExit(result.stderr.strip() or "Worker request failed")
        out = json.loads(result.stdout)
    if isinstance(out, dict) and (out.get("error") or out.get("ok") is False):
        raise SystemExit(f"hub refused: {out.get('error', out)}")
    return out


def view(name, arg=""):
    out = _call("/labagent-view?" + urlencode({"view": name, "slug": arg}))
    if isinstance(out, dict) and "agents" in out and name.startswith("health"):
        raise SystemExit("the hub does not know this view yet: apply sql/health.sql (tools/deploy.sh sql sql/health.sql ...)")
    return out


def action(body):
    return _call("/labagent-action", {**body, "actor": "deploy"})


# ------------------------------------------------------------------ files

def load(paths=None):
    """[(file, check)] from the given files (default: all), plus parse errors."""
    files = sorted(paths) if paths else sorted(CHECKS.glob("*.toml"))
    out, errs = [], []
    for f in files:
        try:
            data = tomllib.loads(Path(f).read_text())
        except (OSError, tomllib.TOMLDecodeError) as e:
            errs.append(f"{Path(f).name}: {e}")
            continue
        extra = set(data) - {"check"}
        if extra:
            errs.append(f"{Path(f).name}: only [[check]] tables allowed, found {', '.join(sorted(extra))}")
        if not isinstance(data.get("check", []), list):
            errs.append(f"{Path(f).name}: use [[check]] (array of tables)")
            continue
        out += [(Path(f).name, c) for c in data.get("check", [])]
    return out, errs


def problems(checks, keys=None):
    errs, seen = [], {}
    for file, c in checks:
        where = f"{file}: {c.get('entity', '?')}#{c.get('name', '?')}"
        errs += [f"{where}: {e}" for e in he.validate(c)]
        if he.validate(c):
            continue
        cid = he.check_id(c)
        if cid in seen:
            errs.append(f"{where}: duplicate check id (also in {seen[cid]})")
        seen[cid] = file
        parts = c["entity"].split(":")
        ip = (parts[2] if parts[0] == "group" and len(parts) > 2 else parts[1]) if len(parts) > 1 else ""
        if ip and file != f"{ip}.toml":
            errs.append(f"{where}: belongs in {ip}.toml")
        # group:backup:<pbs>:<guest> is defined by its checks (lab_cmdb_keys), not by discovery
        if keys is not None and c["entity"] not in keys and not c["entity"].startswith("group:backup:"):
            errs.append(f"{where}: no CMDB item with this key (cmdb_search to find the exact key)")
    return errs


def select(target):
    """Checks matching a file path, an entity, or a check id."""
    p = Path(target)
    if p.suffix == ".toml":
        checks, errs = load([p if p.exists() else CHECKS / p.name])
    else:
        checks, errs = load()
        checks = [(f, c) for f, c in checks if c.get("entity") == target or f"{c.get('entity')}#{c.get('name')}" == target]
    if errs:
        raise SystemExit("\n".join(errs))
    if not checks:
        raise SystemExit(f"no checks match {target}")
    return checks


# ------------------------------------------------------------------ commands

def cmd_validate(args):
    checks, errs = load()
    keys = None if args.offline else set(view("health_keys"))
    errs += problems(checks, keys)
    for e in errs:
        print(e)
    secrets = sorted({n for _, c in checks for n in he.secret_names(c)})
    print(f"{len(checks)} checks in {len({f for f, _ in checks})} files, {len(errs)} problem(s)"
          + (f"; secrets referenced: {', '.join(secrets)}" if secrets else ""))
    return 1 if errs else 0


def cmd_test(args):
    checks = select(args.target)
    errs = problems(checks)
    if errs:
        print("\n".join(errs))
        return 1
    specs = [c for _, c in checks]
    if args.remote:
        r = subprocess.run(["ssh", "-o", "BatchMode=yes", WORKER, f"python3 -B {REMOTE_WORKER} probe"],
                           input=json.dumps(specs), capture_output=True, text=True, timeout=180)
        if r.returncode:
            print(r.stderr.strip() or r.stdout.strip())
            return 1
        results = json.loads(r.stdout)
    else:
        # patches / certs judge collected data: fetch it the way the worker does
        feeds = action({"action": "patch_view", "view": "patch_feeds"}) if any(c["kind"] in ("patches", "certs") for c in specs) else None
        results = [{"id": he.check_id(c), **he.run(c, ro=None, secrets={}, feeds=feeds)} for c in specs]
    bad = 0
    for res in results:
        ms = f" {res['latency_ms']} ms" if "latency_ms" in res else ""
        print(f"{paint(res['status']):>10}  {res['id']}{ms}\n            {res['detail']}")
        bad += res["status"] not in ("up",)
    if any(r["status"] == "error" and "--remote" in r["detail"] for r in results):
        print("container/systemd checks: run again with --remote")
    return 1 if bad else 0


def cmd_worklist(args):
    data = view("health_coverage", str(args.limit))
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    tiers = data.get("tiers", {})
    for t, c in sorted(data.get("counts", {}).items()):
        print(f"tier {t} {tiers.get(t, '')}: {c['done']}/{c['total']} have a real check")
    print()
    for row in data.get("todo", []):
        hints = [f"kuma: {row['kuma']}" if row.get("kuma") else "", f"routes: {row['routers']}" if row.get("routers") else "",
                 f"backend: {row['backends']}" if row.get("backends") else "", f"ports: {row['ports'][:80]}" if row.get("ports") else "",
                 f"legacy tcp {row['legacy_tcp_port']}" if row.get("legacy_tcp_port") else "",
                 f"has: {row['has']}" if row.get("has") else "", row.get("observed", "")]
        print(f"[{row['tier']}] {row['entity']}  ({row.get('name', '')})  -> {row['file']}")
        print("     " + " · ".join(h for h in hints if h))
    return 0


def cmd_status(args):
    data = view("health", args.status or "")
    c = data.get("counts") or {}
    print(" · ".join(f"{k} {v}" for k, v in c.items() if k != "by_kind" and v) + f" · open incidents {data.get('open_incidents', 0)}")
    for row in data.get("checks", []):
        st = row.get("status") or ("off" if not row.get("enabled", True) else "pending")
        if args.status or st != "up":
            print(f"{paint(st):>10}  {row['id']}  {row.get('detail') or ''}")
    return 0


def cmd_sync(args):
    checks, errs = load()
    if args.only:
        selected = set(args.only)
        checks = [(f, c) for f, c in checks if he.check_id(c) in selected]
        missing = selected - {he.check_id(c) for _, c in checks}
        errs += [f"Unknown check ID: {key}" for key in sorted(missing)]
    errs += problems(checks, set(view("health_keys")))
    if errs:
        print("\n".join(errs))
        print("nothing synced")
        return 1
    sync_id = str(uuid.uuid4())
    rows = [{"id": he.check_id(c), "entity": c["entity"], "name": c["name"], "kind": c["kind"], "spec": c,
             "hash": he.spec_hash(c), "interval": c.get("interval", 120), "fails_to_alert": c.get("fails_to_alert", 3),
             "enabled": c.get("enabled", True), "file": f} for f, c in checks]
    changed, skipped, kept = 0, [], []
    for i in range(0, len(rows), 25):
        out = action({"action": "health_sync_batch", "sync_id": sync_id, "checks": rows[i:i + 25], "restore": bool(args.only)})
        changed += out.get("changed", 0)
        skipped += out.get("skipped") or []
        kept += out.get("kept_edits") or []
    files = {r["id"]: r["file"] for r in rows}
    for k in skipped:   # removed in the app (lab_health_removed); `sync --only <id>` restores one
        print(f"  skipped {k}: removed in the app, delete it from {files.get(k)}")
    for k in kept:
        print(f"  kept app edit of {k}: `tools/health.py edits --write` copies it into {files.get(k)}")
    rows = [r for r in rows if r["id"] not in set(skipped)]
    if args.only:
        print(f"synced {len(rows)} selected checks: {changed} added or changed")
        return 0
    out = action({"action": "health_sync_finish", "sync_id": sync_id, "total": len(rows)})
    removed = out.get("removed") or []
    print(f"synced {len(rows)} checks: {changed} added or changed, {len(removed)} removed")
    for r in removed:
        print(f"  removed {r}")
    return 0


def _toml_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)   # a JSON string is a valid TOML basic string
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{_toml_key(k)} = {_toml_value(x)}" for k, x in v.items()) + " }"
    raise ValueError(f"cannot write {type(v).__name__} to TOML")


def _toml_key(k):
    return k if k.replace("_", "").replace("-", "").isalnum() else json.dumps(k)


def toml_check(spec):
    """One [[check]] table, entity/name/kind first, note last (the hand-written layout)."""
    first, last = ("entity", "name", "kind"), ("note",)
    keys = [k for k in first if k in spec] + [k for k in spec if k not in first + last] + [k for k in last if k in spec]
    width = max(len(k) for k in keys)
    return "[[check]]\n" + "".join(f"{k.ljust(width)} = {_toml_value(spec[k])}\n" for k in keys)


def cmd_edits(args):
    edits = view("health_edits")
    if not edits:
        print("no checks edited in the app")
        return 0
    by_file = {}
    for e in edits:
        by_file.setdefault(e["file"], []).append(e)
    for f, items in by_file.items():
        for e in items:
            print(f"{f}: {e['id']} (edited {e['edited_at'][:16]} by {e.get('actor') or '?'})")
            if not args.write:
                print("  " + toml_check(e["spec"]).replace("\n", "\n  ").rstrip())
        if not args.write:
            continue
        path = CHECKS / f
        text = path.read_text()
        head, *blocks = text.split("[[check]]")
        out, done = [head], set()
        for b in blocks:
            body = tomllib.loads("[[check]]" + b)["check"][0]
            hit = next((e for e in items if e["id"] == he.check_id(body)), None)
            if hit:   # keep the blank lines after the block; comments inside it are lost
                trail = b[len(b.rstrip()):] or "\n"
                out.append("\n" + toml_check(hit["spec"])[len("[[check]]\n"):].rstrip("\n") + trail)
                done.add(hit["id"])
            else:
                out.append(b)
        new = "[[check]]".join(out)
        tomllib.loads(new)   # never write a file that no longer parses
        path.write_text(new)
        for e in items:
            print(f"  {'wrote' if e['id'] in done else 'NOT FOUND in file'} {e['id']}")
    if args.write:
        print("now: tools/health.py validate, commit the site repo, tools/deploy.sh health (the app edits then match the files)")
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate"); v.add_argument("--offline", action="store_true", help="skip the CMDB key check")
    t = sub.add_parser("test"); t.add_argument("target"); t.add_argument("--remote", action="store_true")
    w = sub.add_parser("worklist"); w.add_argument("--limit", type=int, default=30); w.add_argument("--json", action="store_true")
    s = sub.add_parser("status"); s.add_argument("status", nargs="?")
    sync = sub.add_parser("sync")
    sync.add_argument("--only", action="append", metavar="CHECK_ID", help="sync an exact ID without removing other checks")
    e = sub.add_parser("edits"); e.add_argument("--write", action="store_true", help="copy the app edits into their files")
    args = p.parse_args()
    return {"edits": cmd_edits, "validate": cmd_validate, "test": cmd_test, "worklist": cmd_worklist, "status": cmd_status, "sync": cmd_sync}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
