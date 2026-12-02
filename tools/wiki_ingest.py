#!/usr/bin/env python3
"""One-time import of a markdown docs folder into the Syndex wiki (sql/wiki.sql).

  tools/wiki_ingest.py <docs dir> [--apply] [--only <service>]

Layout it understands (the old homelab docs layout):
  <service>/notes/setup.md, troubleshooting.md, other *.md   -> one page per service, one section per file
  <service>/*.md                                             -> extra sections on that service's page
  service_docs/<Name>.md                                     -> merged into the matching service page, else its own page
  <root>/<NAME>.md                                           -> own page (except the index / generated files below)
Skipped: generated files (notes/live-state.md, hosts/, index.md, homelab_index.md, SERVICE_COMMANDS.md,
TRAEFIK_ROUTES.md), agent rule files and scratch notes. CMDB items whose name matches the service are linked at the
top with [[ci:<key>]]. Pages that already exist are left alone (wiki_save refuses a second page with the same name).

Without --apply it prints a summary and writes the SQL to stdout's sibling file; --apply runs it on the database host
(site config db.ssh / db.name).
"""
import json, os, re, shlex, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from siteconf import get  # noqa: E402

SKIP_ROOT = {"index.md", "homelab_index.md", "service_commands.md", "traefik_routes.md", "agents.md", ".gemini_rules.md",
             "tmp_update.md", "goose_debug_report.md"}
SKIP_ROOT_RX = re.compile(r"^doc_corrections", re.I)
SKIP_DIRS = {"hosts", "_archive", "scripts", ".git", "service_docs"}
MERGE = {"homeassistant": "home-assistant", "influxdb2": "influxdb", "redis-temp": "redis",   # folder / legacy note slug -> page slug
         "adguard": "adguard-home", "bitwarden": "vaultwarden", "home-assistant-haos": "home-assistant", "influxdb1": "influxdb",
         "invoice-ninja": "invoiceninja", "jellyfin-gpu": "jellyfin", "mail-server": "mailcow", "qdrant-server": "qdrant"}
ORDER = {"setup": 0, "readme": 1, "troubleshooting": 2}


def slug(t):
    return re.sub(r"[^a-z0-9]+", "-", str(t or "").lower()).strip("-")[:80]


def read(p):
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read().strip()


def first_h1(text):
    m = re.search(r"^#\s+(.+)$", text, re.M)
    return m.group(1).strip() if m else None


def body_without_h1(text):
    return re.sub(r"\A\s*#\s+.+\n?", "", text, count=1).strip()


def section_title(fname):
    base = os.path.splitext(fname)[0]
    return {"setup": "Setup", "troubleshooting": "Troubleshooting", "readme": "Overview"}.get(base.lower(),
           base.replace("_", " ").replace("-", " ").strip().capitalize())


def collect(root):
    pages = {}   # slug -> {title, sections: [(title, text, src)]}

    def page(sl, title):
        return pages.setdefault(sl, {"title": title, "sections": [], "names": {sl}})

    for svc in sorted(os.listdir(root)):
        d = os.path.join(root, svc)
        if not os.path.isdir(d) or svc in SKIP_DIRS or svc.startswith("."):
            continue
        sl = MERGE.get(slug(svc), slug(svc))
        files = []
        nd = os.path.join(d, "notes")
        if os.path.isdir(nd):
            files += [os.path.join(nd, f) for f in os.listdir(nd) if f.endswith(".md") and f != "live-state.md"]
        files += [os.path.join(d, f) for f in os.listdir(d) if f.endswith(".md")]
        if not files:
            continue
        files.sort(key=lambda p: (ORDER.get(os.path.splitext(os.path.basename(p))[0].lower(), 5), p))
        texts = [(p, read(p)) for p in files]
        texts = [(p, t) for p, t in texts if t]
        if not texts:
            continue
        h1 = first_h1(texts[0][1]) or svc
        title = re.sub(r"(?:\s*[—–:-]\s*|\s+)(?:host\s+)?(?:setup|troubleshooting|notes|documentation|readme)\b.*$", "", h1, flags=re.I).strip() or svc
        pg = page(sl, title)
        pg["names"].add(slug(svc))
        for p, t in texts:
            pg["sections"].append((section_title(os.path.basename(p)), body_without_h1(t), os.path.relpath(p, root)))

    sd = os.path.join(root, "service_docs")
    if os.path.isdir(sd):
        for f in sorted(os.listdir(sd)):
            if not f.endswith(".md"):
                continue
            t = read(os.path.join(sd, f))
            if not t:
                continue
            name = os.path.splitext(f)[0].replace("_", " ")
            sl = MERGE.get(slug(name), slug(name))
            if sl in pages:
                pages[sl]["sections"].append(("Older notes", body_without_h1(t), "service_docs/" + f))
            else:
                pg = page(sl, first_h1(t) or name)
                pg["sections"].append(("Notes", body_without_h1(t), "service_docs/" + f))
                pg.setdefault("tags", ["legacy"])

    for f in sorted(os.listdir(root)):
        if not f.endswith(".md") or f.lower() in SKIP_ROOT or SKIP_ROOT_RX.match(f):
            continue
        t = read(os.path.join(root, f))
        if t:
            name = first_h1(t) or os.path.splitext(f)[0].replace("_", " ").title()
            page(slug(name), name)["sections"].append((None, body_without_h1(t), f))
    return pages


def ci_index():
    """name slug -> [(key, name, type)] from the CMDB"""
    out = psql("SELECT lab_cmdb_cis();")
    idx = {}
    for x in json.loads(out or "[]"):
        if x.get("type") not in ("server", "guest", "service", "compose", "route"):
            continue
        for n in {slug(x.get("name")), slug(re.sub(r"^(root|docker)-|-\d+$", "", x.get("name") or ""))}:
            if n:
                idx.setdefault(n, []).append((x["key"], x.get("name") or x["key"], x["type"]))
    return idx


def psql(sql, apply_file=None):
    db, name = get("db.ssh"), get("db.name")
    cmd = f"su - postgres -c {shlex.quote('psql -d ' + shlex.quote(name) + ' -X -q -At -v ON_ERROR_STOP=1')}"
    r = subprocess.run(["ssh", db, cmd], input=sql, text=True, capture_output=True)
    if r.returncode:
        sys.exit(r.stderr.strip()[:2000])
    return r.stdout.strip()


def render(pg, cis, day):
    keys, seen = [], set()
    rank = {"server": 0, "guest": 1, "service": 2, "compose": 3, "route": 4}
    for n in sorted(pg["names"]):
        for k, nm, t in sorted(cis.get(n, []), key=lambda x: rank[x[2]]):
            if k not in seen:
                seen.add(k); keys.append((k, nm))
    lines = []
    if keys:
        lines.append("**CMDB:** " + " · ".join(f"[[ci:{k}|{nm}]]" for k, nm in keys[:8]))
        lines.append("")
    multi = len(pg["sections"]) > 1
    for title, text, src in pg["sections"]:
        if multi and title:
            lines += [f"# {title}", ""]
        lines += [text, ""]
    srcs = ", ".join(s for _, _, s in pg["sections"])
    lines.append(f"---\n*Imported from the homelab docs ({srcs}) on {day}. The wiki agent checks it against the lab.*")
    return "\n".join(lines).strip() + "\n"


def main(argv):
    if not argv or argv[0].startswith("-"):
        sys.exit(__doc__)
    root, apply = argv[0], "--apply" in argv
    only = argv[argv.index("--only") + 1] if "--only" in argv else None
    pages = collect(root)
    if only:
        pages = {k: v for k, v in pages.items() if k == slug(only)}
    cis = ci_index()
    day = time.strftime("%Y-%m-%d")
    sql = ["BEGIN;"]
    for sl, pg in sorted(pages.items()):
        body = render(pg, cis, day)
        tag = "$wk" + str(abs(hash(sl)) % 10**6) + "$"
        assert tag not in body
        tags = ["imported"] + pg.get("tags", [])
        sql.append(f"SELECT {tag}{sl}{tag}, lab_wiki_save(NULL, {tag}{pg['title']}{tag}, {tag}{body}{tag}, "
                   f"ARRAY[{', '.join(repr(t) for t in tags)}]::text[], NULL, 'import', 'Imported from the homelab docs')->>'ok';")
    sql.append("COMMIT;")
    text = "\n".join(sql)
    linked = sum(1 for pg in pages.values() if any(slug(n) in cis for n in pg["names"]))
    print(f"{len(pages)} pages ({linked} with CMDB links), {sum(len(p['sections']) for p in pages.values())} sections", file=sys.stderr)
    if not apply:
        print(text)
        return
    out = psql(text)
    ok = sum(1 for l in out.splitlines() if l.endswith("|true"))
    skipped = [l.split("|")[0] for l in out.splitlines() if not l.endswith("|true")]
    print(f"created {ok}, skipped {len(skipped)} (already there): {', '.join(skipped[:20])}", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1:])
