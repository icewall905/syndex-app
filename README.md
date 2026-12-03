# Syndex

*by TDGS Studios*

**Syndex = syndicate + index.** A syndicate of AI agents keeps your infrastructure in order, and an index (the CMDB)
gives you the complete overview: every host, guest, service, relationship, check and incident in one place.

- **The syndicate**: agents that each own one job and run on your own n8n against your own LLM endpoint:
  Wazuh alert agent (security findings, CVEs), Dispatcher (investigates any Inbox item, including outages found by
  the health checks), Syndex Overseer (hub errors, CMDB patrol, self-repair), Syndex Scout (network
  inventory), Syndex Status (public incident wording), Assistant and the Matrix chat agent. General host repair plans wait for owner approval. Automatic repair and patching have separate opt-in policies.
- **The index**: a CMDB of servers, guests and services with typed relationships, topology and blast radius,
  typed health checks (Syndex's own service monitor, no external uptime tool needed), an incident register
  (`INC-H` health, `INC-W` Wazuh, `INC-O` Overseer, `INC-D` stand-alone dispatches), patch state, backups and change history.
- **The hub**: one web dashboard and operations console (e.g. https://agents.example.net) that ties both together:
  what needs you, what every agent did and why (Replay Theater), and the full inventory. An API and MCP server give
  shell agents the same view.

This repo holds the hub (`hub/`, `sql/`, `n8n/`, `tools/`), the health check spec (`health/`), the **Syndex**
Android app (`android/`) and the **tdgs Status** app for the public status page (`status-android/`).

## Architecture

```mermaid
flowchart LR
  subgraph clients[Clients]
    web[Browser]
    app[Syndex / tdgs Status apps]
    sh[Shell agents via MCP]
  end
  subgraph hubhost[Hub host: Docker]
    hub[hub container<br/>server.py + static pages<br/>API, MCP, status page]
  end
  subgraph n8n[n8n]
    agents[Agents: Wazuh, Dispatcher, Overseer,<br/>Scout, Status, Assistant, Matrix]
    guard[SSH guards<br/>read-only checks + approved plans]
  end
  db[(PostgreSQL<br/>Syndex schema)]
  worker[Worker host<br/>agents-cmdb-*.timer<br/>health, discovery, patching]
  jump[Jumphost<br/>topology timer]
  hosts[Your hosts]
  llm[LLM endpoint, Qdrant,<br/>SearXNG]
  opt[Optional sources: Wazuh,<br/>Matrix + hookshot, Traefik, Proxmox / PBS]

  web --> hub
  app --> hub
  sh --> hub
  hub <-->|webhooks| agents
  agents <--> db
  agents --> llm
  agents --> guard --> jump
  jump -->|ssh agent@host| hosts
  worker -->|lab token, webhooks| agents
  worker -->|read-only probes| hosts
  opt --> agents
```

The hub talks to n8n webhooks only; n8n owns the database connection. The worker host runs the typed health checks
and the daily discovery sweep, and the jumphost is the single SSH entry point for the agents (`agent` account on every
host, see [docs/OPERATIONS.md](docs/OPERATIONS.md#ssh-account)).

## Features

- **Inbox and approvals**: one queue of what needs you, with evidence, dispatch, mute, snooze and bulk actions; repair
  plans show target, evidence, exact command, precondition, verification and rollback before you approve them.
- **Replay Theater**: every agent run replayed step by step, tool call by tool call.
- **CMDB**: servers, guests, services and routes with typed relationships, topology, blast radius, gaps and history;
  kept current by discovery, the Scout and the Overseer's patrol.
- **Service monitor**: typed health checks (`http`, `tcp`, `tls`, `dns`, `container`, `systemd`, `disk`, `backup`,
  `artifact`, `inventory`, `patches`, `certs`) declared in TOML, run by the worker every 2 minutes, with uptime
  history, `INC-H` incidents and automatic dispatch to the Dispatcher.
- **Patching**: pending security updates, reboot flags, kernel drift, TLS expiry; a weekly patch agent that snapshots,
  upgrades, re-checks and rolls back.
- **Automatic repair** for exact standard templates (start an exited container or a failed unit), rate-limited and off by default on new installs.
- **Wazuh CVE triage** with shortcuts that need no LLM run, CVE research, mitigation plans and patch rechecks.
- **Public status page** with agent-written incident updates, and an Android app for it.
- **API and MCP server** with read/write tokens and an audit log, so coding agents can work the same queue.
- **Android app** with approval notifications, a watchdog and the full CMDB.
- Notifications through the apps, ntfy or Pushover; maintenance window; accounts with admin and viewer roles.

## Requirements

| | component | notes |
|---|---|---|
| required | PostgreSQL 13+ | holds the Syndex schema (`sql/`); n8n's Postgres credential reaches it |
| required | n8n | with the community node `n8n-nodes-searxng` and the LangChain (AI agent) nodes |
| required | OpenAI-compatible LLM endpoint | chat models for the agents; the hub's `/v1` gateway can sit in front |
| optional | Qdrant + an embeddings model | knowledge-base integrations |
| required | SearXNG | web research (CVE lookups, vendor advisories) |
| required | a jumphost with SSH to your hosts | agents connect as `agent@<host>` through it |
| required | Docker (Compose) | runs the hub container (or the whole stack: `deploy/`) |
| required | Python 3.11+ | tools, builders, the CMDB worker (`tomllib`) |
| required | Node.js | syntax checks and tests for the workflow builders |
| optional | Wazuh | security alerts and vulnerability findings |
| optional | Matrix + hookshot | chat agent |
| optional | Traefik | route discovery, route health checks, TLS expiry |
| optional | Proxmox VE / Proxmox Backup Server | guest inventory, topology, snapshots for patching, backup checks |
| optional | ntfy, Pushover | notifications |
| optional | an MCP gateway | extra tools for the Assistant and chat agent |

## Quick start

For one Docker host, follow the [Compose guide](deploy/README.md). It starts the containers, then walks through
n8n credentials, workflow activation and the first health check. For existing Postgres or n8n, use the split install:

1. Read [docs/SETUP.md](docs/SETUP.md): it walks through n8n, the database, the hub, the worker and the jumphost.
2. `cp -r site.example site`, make `site/` a private git repo of your own, and fill in `site/syndex.toml`.
3. `tools/deploy.sh init`, then put the printed tokens in the hub's `.env` and start it.
4. Create the core n8n credentials, then `tools/push_workflow.py --core` (creates the workflows and registers the agents),
   then `tools/deploy.sh worker`.
5. Or let a coding agent do it: point it at [AGENTS.md](AGENTS.md).

## Site data (public repo, private values)

[`syndex-app`](https://github.com/icewall905/syndex-app) is the public source repository. Publish generic source,
tests and examples only. Use documentation ranges such as `192.0.2.0/24` and example domains in tracked files.
Keep real hostnames, addresses, inventory, workflow exports and IDs, tokens, configuration, logs and deployment
notes on your internal infrastructure. Keep them out of commits, issues, pull requests, CI and release assets.

Create your ignored site directory with `cp -r site.example site`. Run deployment tools from a trusted checkout
with your private `site/` configuration. They send changes directly to the configured internal hosts and n8n instance.
A push to GitHub publishes source and runs CI. Deployment is a separate operator action. See
[Day to day](docs/SETUP.md#day-to-day) for the commands.

| `site/` path | what |
|---|---|
| `syndex.toml` | every installation value: hosts, URLs, networks, protected hosts, LLM backends (`tools/siteconf.py` reads it) |
| `n8n/ids.json` | your n8n workflow and credential ids; `tools/push_workflow.py` fills and uses it |
| `n8n/secrets.json` | values for `@@secret:name@@` placeholders in workflows |
| `sql/` | site-specific SQL seeds, applied after the schemas by `tools/deploy.sh sql` |
| `health/checks/*.toml`, `health/route_overrides.toml` | your health checks ([health/README.md](health/README.md)) |
| `n8n/live/`, `n8n/inputs/` | live workflow snapshots (`tools/pull.sh`) and builder inputs |
| `cmdb/` | CMDB handoffs, coverage and reconciliation notes |
| `CLAUDE.md`, `DEPLOY.md` | notes for you and your coding agents about this one installation |
| `values.tsv` | optional: `kind<TAB>real<TAB>example` map, for maintainers who publish from their own lab |

Without `site/`, tools fall back to `site.example/syndex.toml`, so a fresh checkout runs against example addresses.

`values.tsv` is for people who develop Syndex against a real lab while keeping the repo public: with it present,
`tools/sitevals.py run CMD` mirrors the repo into `.site-build/` with the real values put back and runs `CMD` there,
and the lab tools (`deploy.sh`, `pull.sh`, `push_workflow.py`, `preview.py`, `health.py`, `ro_probe.sh`, the
builders) do that by themselves. `python3 tools/sitevals.py check` fails if a real value is in any tracked file.

## Layout

| path | what | goes live via |
|---|---|---|
| `hub/server.py` | stdlib Python server: static files, sign-in, API, MCP, proxy to n8n webhooks | `tools/deploy.sh server` |
| `hub/static/` | the pages (overview, history, agents, Wazuh, CMDB, service health, incidents, status, Kuma history), `common.js/.css`, `replay.js` | `tools/deploy.sh static` |
| `hub/docker-compose.yml` | the hub's Compose project (`hub.compose_dir` on the hub host) | by hand |
| `sql/*.sql` | schema and functions: agents, Wazuh, incidents, CMDB, health, patching, Overseer, Scout, status, API; `kuma_agent.sql` keeps the shared repair gate and Kuma history | `tools/deploy.sh sql [file]` |
| `n8n/lab_build.py` | builds `labagent-hub`, `labagent-dispatcher`, `lab-ssh-guard`, `syndex-overseer`, `syndex-scout`, `syndex-status`, `syndex-assistant` into `n8n/generated/` | `tools/push_workflow.py` |
| `n8n/wazuh_build.py`, `n8n/wazuh_guard.js` | builds `wazuh-ssh-guard`, the read-only guard behind every agent's `ssh_check` | `tools/push_workflow.py` |
| `n8n/collector.js`, `n8n/agent_fix_plan.js` | execution summarizer and shared repair-plan helpers, inlined by the builder | rebuild + push |
| `n8n/workflows/` | workflows without a builder (Wazuh alert agent, Matrix chat agent, Scout watch, SSH jumphost tool; the retired Kuma troubleshooter), sanitized | `tools/push_workflow.py` |
| `n8n/inputs/` | sanitized inputs `lab_build.py` reads (SSH tool, Matrix and Kuma workflows) | — |
| `n8n/n8nids.py` | `@@wf:name@@` / `@@cred:key@@` placeholders, credential roles, push order | — |
| `n8n/generated/` | last build output | — |
| `deploy/` | optional all-in-one Compose stack (`deploy/up.sh`) | `deploy/up.sh` |
| `site.example/` | template for your private `site/` (`syndex.toml`, `n8n/ids.json`, example health checks, `sql/` and agent notes) | `cp -r site.example site` |
| `tools/siteconf.py` | reads `syndex.toml` for tools, worker and hub | — |
| `tools/deploy.sh` | `init`, `sql`, `static`, `server`, `worker`, `health`, `src` | — |
| `tools/push_workflow.py` | create-or-update workflows by name over REST (`--core`, `--diff`, `--register`) | — |
| `tools/sanitize_workflow.py` | publish a live workflow from `site/n8n/live/` into `n8n/workflows/` | — |
| `tools/leakscan.py`, `tools/sitevals.py` | leak guards for the public repo | pre-commit, CI |
| `tools/cmdb_worker.py`, `tools/health_engine.py`, `tools/patch_agent.py` | health, discovery, patch worker on the worker host | `tools/deploy.sh worker` |
| `tools/topology_refresh.py` | topology edges (datastores, routes, MACs), runs on the jumphost | by hand |
| `tools/health.py` | `validate` / `test [--remote]` / `worklist` / `status` / `sync` for check authors | — |
| `tools/ro/syndex-ro`, `tools/ro_probe.sh` | read-only SSH probe (container and unit state) on hosts | `tools/ro_probe.sh --apply` |
| `tools/agent_account.sh` | `--check` / `--apply` the `agent` login account on hosts | by hand |
| `tools/systemd/` | timers and services for the worker, jumphost, restore test and watchdog | `deploy.sh worker` / by hand |
| `health/` | health check spec and examples | — |
| `android/`, `status-android/` | the two Android apps ([android/README.md](android/README.md), [status-android/README.md](status-android/README.md)) | GitHub Actions releases |

`syndex-scout` is built by `lab_build.py`, but its live copy in n8n may be newer: compare with
`tools/push_workflow.py --diff` before pushing a rebuild.

## Working on it

```bash
tools/install-hooks.sh                  # pre-commit: tools/leakscan.py on staged files + tools/sitevals.py check
python3 tools/leakscan.py               # whole repo (also runs in CI: .github/workflows/public-check.yml)
tools/preview.py                        # hub on http://127.0.0.1:9458 against live data, no sign-in
tools/pull.sh                           # refresh site/n8n/live/, report drift vs deployed files
```

Tests:

```bash
node n8n/wazuh_guard_test.js
node n8n/wazuh_mitigation_selftest.js
python3 tools/health_selftest.py
python3 tools/health.py validate --offline
python3 tools/patch_agent_selftest.py
PSQL="psql -h localhost -U postgres -d syndex_test" tools/sql_selftest.sh   # sql/ on an empty database, twice
node n8n/agent_fix_plan_test.js | psql -X -q -f -     # against your Syndex database; every row pass = t
```

Previews hit the **live** webhooks: buttons do real things. Day-to-day commands are in
[docs/OPERATIONS.md](docs/OPERATIONS.md#working).

## Documentation

| doc | what |
|---|---|
| [docs/SETUP.md](docs/SETUP.md) | installing Syndex from scratch |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | how it works and how to run it: deploy, worker, agents, approvals, patching, backups, API/MCP, accounts |
| [AGENTS.md](AGENTS.md) | instructions for coding agents installing or working on Syndex |
| [health/README.md](health/README.md) | health check spec |
| [android/README.md](android/README.md), [status-android/README.md](status-android/README.md) | the apps |
| [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) | contributing, reporting vulnerabilities |

---

© 2026 TDGS Studios · MIT License ([LICENSE](LICENSE))
