# Setting up Syndex

This guide takes you from an empty checkout to a running Syndex: the hub, its database, the n8n agents and the
CMDB worker. If you would rather have a coding agent do it with you, point it at [AGENTS.md](../AGENTS.md). It follows
the same steps and asks you for what it can't know.

Want everything on one Docker host? [deploy/README.md](../deploy/README.md) covers the one-host installation, including database initialization and workflow registration.

Steps 1–6 give you a hub with agents. Steps 7–10 add SSH access to managed hosts, the worker, health checks,
and optional Android apps.

## 0. What you need

| | required | notes |
|---|---|---|
| PostgreSQL 13+ | yes | one database for Syndex (any name, `db.name`); tools run `psql` on that host over SSH as root → `su - postgres` |
| n8n (self-hosted) | yes | REST API enabled and an API key; community node `n8n-nodes-searxng`; the LangChain nodes ship with n8n |
| OpenAI-compatible LLM endpoint | yes | llama.cpp, vLLM, Ollama (`/v1`), LiteLLM, OpenRouter …; the hub also serves a `/v1` gateway that routes per agent role |
| Qdrant + an embeddings model | optional | knowledge-base integrations (collection `Homelab`) |
| SearXNG | yes | web search for the Dispatcher, Wazuh agent and Assistant |
| A Docker host for the hub | yes | `python:3.12-alpine`, no build step |
| A jumphost | yes | every agent SSH goes `n8n → jumphost → agent@<host>` |
| A worker host | yes | runs the CMDB / health timers (systemd, Python 3.11+); can be the jumphost or the hub host |
| Your workstation | yes | Python 3.11+, `node`, `ssh` with keys to the hub, database and worker hosts |
| Wazuh | optional | security findings → the Wazuh alert agent |
| Matrix + hookshot | optional | the chat agent |
| Traefik, Proxmox VE / PBS | optional | routes, topology, guests, backups and restore tests |
| ntfy / Pushover | optional | phone notifications, off-site watchdog |

## 1. Your private site repo

Keep your installation's addresses, check definitions, n8n IDs and deployment notes in an ignored `site/`
directory on a trusted machine. If you version that directory, use an internal Git server and exclude secret files.
Start it from the template:

```bash
cp -r site.example site
```

```bash
tools/install-hooks.sh
```

The source repository ignores `site/`. Keep its checkout on a trusted host or internal Git server. Never add
credentials or app data to the public source checkout. The pre-commit hook checks staged source changes.

Edit `site/syndex.toml`. Every key is commented. The important ones:

- `[hub] ssh`, `compose_dir`: where the hub's Compose project lives
- `[db] ssh`, `name`: the Postgres host and database
- `[worker] ssh`: the CMDB / health worker host
- `[jumphost] ssh`: the jumphost the agents SSH through
- `[n8n] url`: your n8n's public address
- `[site] networks`, `domains`: what health checks, discovery and nmap may touch
- `[site] owner`: your name, as the agents should address you

Optional: `tools/sitevals.py` lets you keep using the example values in docs and scripts while your real ones
are filled in at run time. See the README, "Site data". You only need it if you contribute back.

## 2. Prepare n8n credentials

Create your n8n API key and save it in `~/.n8n-api-key` with mode 600 on the operator workstation. The importer
also accepts a path in `N8N_API_KEY_FILE`. The hub and its API token are needed before you can finish this step.
Start the hub in step 3 and return here for the token-backed credentials.

Create these in n8n (*Credentials → Add*). Then put each id in `site/n8n/ids.json` under `credentials`, as
`"key": {"id": "<id>", "name": "<name>"}`. The id is the last part of the credential's URL in n8n.

| key | n8n type | what |
|---|---|---|
| `db` | Postgres | the Syndex database (step 3) |
| `n8n-api` | Header Auth | header `X-N8N-API-KEY`, value = an n8n API key (the hub collector reads executions) |
| `llm` | OpenAI | base URL `http://<hub host>:9457/v1` (the hub's gateway, routes per agent role; API key = a Syndex API token from Settings, created after step 3; alternatively point it directly at your LLM endpoint) |
| `llm-direct` | OpenAI | your LLM endpoint directly (fallback when the gateway is down) |
| `searxng` | SearXNG | your SearXNG |
| `ssh-jumphost` | SSH Private Key | the key that logs in to the jumphost |
| `mcp-syndex` | Bearer Auth | a Syndex API token (Settings → API tokens) for the core agents' read-only MCP tools. Point it at the hub using the n8n-accessible hub URL. |

`tools/push_workflow.py` refuses to push a workflow while one of its credentials is missing, and names the one it needs.

## 3. Database and hub

Create the empty database named in `[db] name` as the PostgreSQL administrator, and give the n8n Postgres
credential access to the Syndex tables and functions. For a first install, a dedicated connection using the
database owner is the simplest arrangement. Then initialize the schema and upload the hub files.

```bash
tools/deploy.sh init
```

This copies the hub to `hub.compose_dir` on the hub host and applies every `sql/*.sql` in order, then your
`site/sql/*.sql`. It prints `LAB_TOKEN` and `WAZUH_AGENT_TOKEN`. On the hub host, put them into `.env` together with
`DASHBOARD_USER` and `DASHBOARD_PASSWORD` (`hub/.env.example` explains each variable). Then:

```bash
ssh <hub host> 'cd <compose_dir> && docker compose up -d'
```

Check it at `http://<hub host>:9457/healthz`. Put a reverse proxy with TLS in front of it before you expose it. The
API and MCP endpoints accept bearer tokens. Sign in, create a read-only token for `mcp-syndex` under
**Settings → API tokens**, and finish step 2 before importing workflows. Configure the LLM backends there if using
the hub gateway.

## 4. Workflows

```bash
python3 tools/push_workflow.py --core --dry
```

```bash
python3 tools/push_workflow.py --core
```

The dry run checks credential IDs and workflow dependencies offline. The import creates the core workflows,
records their IDs privately and registers their agents in PostgreSQL. Then:

- Publish or activate the imported workflows in n8n. Publish `lab-ssh-guard`, `wazuh-ssh-guard`,
  `syndex-overseer` and `labagent-dispatcher` before `labagent-hub`, which uses them. Then publish the
  applicable scheduled workflows. Choose the monitored networks before activating Scout.
  `SSH_jumphost_tool` is a subworkflow and has no independent schedule.
- Run `tools/deploy.sh static` to copy `site/n8n/ids.json` to the hub.
- Import optional workflows individually with `tools/push_workflow.py path/to/workflow.json` after the core
  install, then run `python3 tools/push_workflow.py --register` and copy the IDs again.

| Integration | Workflow file and prerequisites |
|---|---|
| Wazuh | `n8n/workflows/wazuh-alert-agent.json`. Uses core credentials. Configure the alert feed in step 6 before testing. |
| Assistant | `n8n/generated/syndex-assistant.json`. Add the `mcp-gateway` Bearer Auth credential and set `[n8n] gateway_mcp_url` to its workflow endpoint. |
| Matrix | `n8n/workflows/matrix-chat-agent.json`. Bring your own `n8n-error`, `save-to-qdrant` and `tool-ha-delete-from-qdrant` workflows and map their IDs. Add Brave Search (`brave`) and bot reply Header Auth (`matrix-reply`, `Authorization: Bearer …`). Set `matrix-hookshot-webhook` in the private `site/n8n/secrets.json` to the hookshot webhook ID. Activate Matrix after configuring hookshot. |
| Legacy Uptime Kuma | `n8n/workflows/kuma-troubleshooter.json`. For existing installations that still use it. Requires direct and local LLM credentials, OpenAI embeddings and Qdrant. Populate the `Service Config` node with your private monitor mapping when needed. New installs use typed health checks. |

## 5. Sign in

Open the hub, sign in as `DASHBOARD_USER`, and on **Settings** set the LLM backends (they default to `[llm]` in
`syndex.toml`), ntfy, and the network ranges the Scout sweeps.

## 6. Feed it

- **Wazuh**: an integration that POSTs alerts (level ≥ 10) to `<n8n>/webhook/wazuh-alert-agent` with header
  `X-Wazuh-Token: <WAZUH_AGENT_TOKEN>`.
- **Service monitoring** needs no feed: Syndex's own health checks (step 9) find outages, open `INC-H` incidents
  and dispatch them.
- **Knowledge base**: anything you save to Qdrant collection `Homelab` (the `save-to-qdrant` tool, or your own
  import) is what agents search first.

## 7. SSH access for the agents

On the jumphost, create the key the agents use, then give every host an `agent` login with NOPASSWD sudo:

```bash
ssh <jumphost> 'ssh-keygen -t ed25519 -N "" -f ~/.ssh/agent_key -C agent@syndex'
```

```bash
tools/agent_account.sh --check
```

```bash
tools/agent_account.sh --apply
```

The host list is `[ssh] agent_hosts`. Hosts listed in `[ssh] root_hosts` (appliances, routers) stay root.

## 8. The CMDB worker

On the worker host, create `/etc/agents-cmdb/worker.env` (root, mode 600):

```
LAB_TOKEN=<the same token as the hub>
# optional: N8N_BASE=https://n8n.example.net/webhook   TRAEFIK_API=http://192.0.2.60:8080
```

Then, from your checkout:

```bash
tools/deploy.sh worker
```

This installs the worker, its config (`/etc/agents-cmdb/syndex.toml`) and the systemd timers: health every 2 min,
discovery, sweep and patch. It also enables them. For container and service checks, the worker needs a read-only
key on each host:

```bash
ssh <worker host> 'ssh-keygen -t ed25519 -N "" -f /etc/agents-cmdb/ro_key -C syndex-health'
```

```bash
tools/ro_probe.sh --apply <host> [<host> ...]
```

The topology timer (`tools/systemd/agents-cmdb-topology.*`) runs on the jumphost. See
[OPERATIONS.md](OPERATIONS.md), "CMDB worker".

## 9. Health checks

Write typed checks per host in `site/health/checks/<host-ip>.toml`. The format is in
[health/README.md](../health/README.md), and examples are in `health/examples/`. Validate, try one, deploy:

```bash
python3 tools/health.py validate
```

```bash
python3 tools/health.py test server:192.0.2.7 --remote
```

```bash
tools/deploy.sh health
```

## 10. Phone apps (optional)

Fork the repo. In GitHub → Settings → Secrets and variables → Actions, set:

- optional variables `SYNDEX_DEFAULT_URL` and `STATUS_DEFAULT_URL` for private builds. A build embeds its default URL, so use a generic URL for any public build
- the signing secrets listed in [android/README.md](../android/README.md)

The workflows in `.github/workflows/` build and publish the APKs.

## Check that it works

- `http://<hub>:9457/healthz` returns ok; `/readyz` through your proxy returns ok.
- The Overview page shows your agents, and **History** fills within a few minutes. The collector runs every 2 min,
  so check that `labagent-hub` is active.
- `python3 tools/push_workflow.py --core --dry --diff` reports `same` for the installed core workflows.
- On the worker host, `journalctl -u agents-cmdb-health` shows check runs, and the CMDB's **Service health** list fills.
- On a disposable check target, stop a test container or send a Wazuh test alert. Confirm it appears in the Inbox and verify recovery.

## Day to day

Publish generic changes to the public `syndex-app` repository. Keep real configuration, check definitions,
database seeds, workflow exports, backups and logs on your internal infrastructure.

Deploy from a trusted checkout connected to your internal network:

1. Run `python3 tools/siteconf.py path` and confirm it resolves to your private site configuration. Check the
   target roles in that file before running a deployment.
2. Run only the commands for the components you changed. Use `tools/deploy.sh static` or `tools/deploy.sh server`
   for hub changes, `tools/deploy.sh sql` for schema or site SQL, and `tools/deploy.sh worker` or
   `tools/deploy.sh health` for worker code or health checks. Use [the Compose guide](../deploy/README.md)
   for a one-host installation.
3. For installed workflows, review `python3 tools/push_workflow.py --core --dry --diff` against your internal n8n
   before importing updates. Keep resolved workflow files and credentials on that network.
4. Verify the affected component on the internal host. See [OPERATIONS.md](OPERATIONS.md) for runbooks.
