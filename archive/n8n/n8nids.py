"""n8n ids are per installation, so nothing in this repo holds one.

Workflows and builders refer to other workflows as @@wf:<name>@@ and to credentials as @@cred:<key>@@
(key = role below). tools/push_workflow.py resolves them from site/n8n/ids.json (template:
site.example/n8n/ids.json), creates a missing workflow on the first push and records its id there.

site/n8n/ids.json:
  {"workflows":   {"labagent-hub": "<n8n workflow id>", ...},
   "credentials": {"db": {"id": "<n8n credential id>", "name": "<its name in your n8n>"}, ...}}
"""
import json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

# role key -> (n8n credential type, name used when ids.json has none). docs/SETUP.md lists what each one is.
CREDS = {
    "db":           ("postgres",        "Syndex DB"),
    "n8n-api":      ("httpHeaderAuth",  "n8n API key"),
    "llm":          ("openAiApi",       "Syndex AI gateway (/v1)"),
    "llm-direct":   ("openAiApi",       "LLM direct"),
    "llm-local":    ("openAiApi",       "LLM local"),
    "embeddings":   ("openAiApi",       "Embeddings"),
    "qdrant":       ("qdrantApi",       "Qdrant"),
    "searxng":      ("searxngApi",      "SearXNG"),
    "brave":        ("braveSearchApi",  "Brave Search"),
    "gotify":       ("gotifyApi",       "Gotify"),
    "ssh-jumphost": ("sshPrivateKey",   "Jumphost SSH key"),
    "mcp-syndex":   ("httpBearerAuth",  "Syndex MCP"),
    "mcp-gateway":  ("httpBearerAuth",  "MCP gateway"),
    "matrix-reply": ("httpHeaderAuth",  "Matrix reply bot"),   # Authorization: Bearer <reply bot token> (Matrix typing indicator)
}

# every workflow Syndex ships, in push order (sub-workflows first so callers can resolve them)
WORKFLOWS = [
    "ssh-jumphost-tool", "syndex-judge", "lab-ssh-guard", "wazuh-ssh-guard", "syndex-overseer", "labagent-dispatcher", "labagent-hub",
    "wazuh-alert-agent", "kuma-troubleshooter", "matrix-chat-agent", "syndex-scout", "syndex-scout-watch",
    "syndex-status", "syndex-assistant", "syndex-wiki",
]
OPTIONAL_WORKFLOWS = {"wazuh-alert-agent", "kuma-troubleshooter", "matrix-chat-agent", "syndex-assistant"}
CORE_WORKFLOWS = [name for name in WORKFLOWS if name not in OPTIONAL_WORKFLOWS]

# workflow -> lab_agent slug (the collector reads these workflows' executions)
AGENT_SLUGS = {
    "wazuh-alert-agent": "wazuh", "kuma-troubleshooter": "kuma", "matrix-chat-agent": "matrix",
    "syndex-assistant": "assistant", "syndex-overseer": "overseer", "syndex-scout": "scout", "syndex-status": "status",
    "syndex-wiki": "wiki",
}

WF_RX = re.compile(r"@@wf:([a-z0-9-]+)@@")
CRED_RX = re.compile(r"@@cred:([a-z0-9-]+)@@")


def wf(name):
    return f"@@wf:{name}@@"


def cred(key):
    t, name = CREDS[key]
    return {t: {"id": f"@@cred:{key}@@", "name": name}}


def ids_path():
    return os.path.join(os.environ.get("SYNDEX_SITE", os.path.join(ROOT, "site")), "n8n", "ids.json")


def load_ids():
    p = ids_path()
    d = json.load(open(p)) if os.path.exists(p) else {}
    d.setdefault("workflows", {}); d.setdefault("credentials", {})
    return d


def save_ids(d):
    p = ids_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        json.dump(d, f, indent=2, sort_keys=True); f.write("\n")


def resolve(obj, ids):
    """Replace placeholders with this installation's ids. Returns (obj, missing) with missing = set of
    'wf:<name>' / 'cred:<key>' that ids.json does not know."""
    missing = set()
    wfs, creds = ids["workflows"], ids["credentials"]

    def s(v):
        def w(m):
            if m.group(1) in wfs:
                return wfs[m.group(1)]
            missing.add("wf:" + m.group(1)); return m.group(0)

        def c(m):
            if m.group(1) in creds:
                return creds[m.group(1)]["id"]
            missing.add("cred:" + m.group(1)); return m.group(0)
        return CRED_RX.sub(c, WF_RX.sub(w, v))

    def walk(o):
        if isinstance(o, dict):
            out = {k: walk(v) for k, v in o.items()}
            # credential reference: also use the credential's name in this n8n
            if isinstance(o.get("id"), str) and CRED_RX.fullmatch(o["id"]) and "name" in o:
                key = CRED_RX.fullmatch(o["id"]).group(1)
                if key in creds and creds[key].get("name"):
                    out["name"] = creds[key]["name"]
            return out
        if isinstance(o, list):
            return [walk(v) for v in o]
        if isinstance(o, str):
            return s(o)
        return o
    return walk(obj), missing


def placeholders(obj, ids):
    """The reverse of resolve: this installation's ids -> placeholders (for publishing a live workflow)."""
    by_id = {v: k for k, v in ids["workflows"].items()}
    cred_by_id = {v["id"]: k for k, v in ids["credentials"].items()}
    rx = re.compile("|".join(map(re.escape, sorted(by_id, key=len, reverse=True)))) if by_id else None
    unknown = set()

    def walk(o, in_creds=False):
        if isinstance(o, dict):
            if in_creds and "id" in o:
                key = cred_by_id.get(o["id"])
                if key is None:
                    unknown.add(f"{o.get('name')} ({o['id']})"); return o
                return {"id": f"@@cred:{key}@@", "name": CREDS[key][1]}
            return {k: walk(v, k == "credentials" or (in_creds and isinstance(v, dict))) for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v) for v in o]
        if isinstance(o, str) and rx:
            return rx.sub(lambda m: wf(by_id[m.group(0)]), o)
        return o
    return walk(obj), unknown
