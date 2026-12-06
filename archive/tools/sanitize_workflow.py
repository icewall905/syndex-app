#!/usr/bin/env python3
"""Publish an n8n workflow from site/ into the public repo.

  tools/sanitize_workflow.py SRC.json DST.json      e.g. site/n8n/live/wazuh-alert-agent.json n8n/workflows/wazuh-alert-agent.json
  tools/sanitize_workflow.py --live                 every live-only workflow: site/n8n/live/<name>.json -> n8n/workflows/
  tools/sanitize_workflow.py --inputs               lab_build.py inputs: site/n8n/inputs/*.json -> n8n/inputs/

Workflow and credential ids become @@wf:name@@ / @@cred:key@@ placeholders (n8n/n8nids.py, from site/n8n/ids.json),
real site values become example values (tools/sitevals.py scrub), and run state (staticData, pinData, versionId,
meta, active) is dropped. It refuses a file that still looks like it holds a secret or an unknown credential.
"""
import glob, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "archive", "n8n")]
import n8nids, sitevals  # noqa: E402

# workflows that have no builder: their live copy is the source (README: Workflows)
LIVE_ONLY = ["wazuh-alert-agent", "kuma-troubleshooter", "matrix-chat-agent", "syndex-scout-watch", "ssh-jumphost-tool"]
KEEP = ("name", "nodes", "connections", "settings")
SECRET_RX = re.compile(r"(Bearer (?!<redacted>|\{\{|=)[A-Za-z0-9_.-]{12,}|syt_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9]{16,}"
                       r"|-----BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,})")


def sanitize(src, dst):
    ids = n8nids.load_ids()
    wf = json.load(open(src))
    name = wf.get("name")
    out = {k: wf[k] for k in KEEP if k in wf}
    own = next((k for k, v in ids["workflows"].items() if v == wf.get("id")), None)
    if own:
        out["id"] = n8nids.wf(own)
    out, unknown = n8nids.placeholders(out, ids)
    if unknown:
        sys.exit(f"{src}: credentials not in site/n8n/ids.json: {', '.join(sorted(unknown))}")
    text = json.dumps(out, indent=2, ensure_ascii=False)
    # tokens pull.sh masked: push_workflow.py fills them in from site/n8n/secrets.json
    key = next((k for k, v in ids["workflows"].items() if v == wf.get("id")), os.path.basename(dst)[:-5])
    text = text.replace("<redacted>", f"@@secret:{key}-token@@")
    if os.path.exists(os.path.join(sitevals.SITE, "values.tsv")):
        text = sitevals.scrubber(sitevals.load())(text)
    m = SECRET_RX.search(text)
    if m:
        sys.exit(f"{src}: looks like a secret; mask it in n8n or here before publishing")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    open(dst, "w", encoding="utf-8").write(text + "\n")
    print(f"{name} -> {os.path.relpath(dst, ROOT)}")


def main(argv):
    if "--live" in argv and "--inputs" in argv:
        return main(["--live"]) or main(["--inputs"])
    if argv == ["--live"]:
        for n in LIVE_ONLY:
            sanitize(os.path.join(sitevals.SITE, "n8n", "live", n + ".json"), os.path.join(ROOT, "archive", "n8n", "workflows", n + ".json"))
    elif argv == ["--inputs"]:
        for p in sorted(glob.glob(os.path.join(sitevals.SITE, "n8n", "inputs", "*.json"))):
            sanitize(p, os.path.join(ROOT, "archive", "n8n", "inputs", os.path.basename(p)))
    elif len(argv) == 2:
        sanitize(*argv)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
