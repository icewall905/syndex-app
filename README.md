# Syndex

*by TDGS Studios*

![Illustration of connected servers and edge devices in a self-hosted lab](docs/images/syndex-lab.webp)

**Syndex = syndicate + index.** A syndicate of AI agents keeps your infrastructure in order, and an index (the CMDB)
gives you the complete overview: every host, guest, service, relationship, check and incident in one place.

- **The syndicate**: agents that each own one job and run in the hub against your own LLM endpoint:
  Wazuh alert agent (security findings, CVEs), Dispatcher (investigates any Inbox item, including outages found by
  the health checks), Syndex Overseer (hub errors, CMDB patrol, self-repair), Syndex Scout (network
  inventory), Wiki (documentation checks), Syndex Status (public incident wording), Assistant and the Matrix chat agent.
  Enrolled repairs can go to Approvals. Automatic repair and patching have separate opt-in policies.
- **The index**: a CMDB of servers, guests and services with typed relationships, topology and blast radius,
  typed health checks (Syndex's own service monitor, no external uptime tool needed), an incident register
  (`INC-H` health, `INC-W` Wazuh, `INC-O` Overseer, `INC-D` stand-alone dispatches), patch state, backups and change history.
- **The hub**: one web dashboard and operations console (e.g. https://agents.example.net) that ties both together:
  what needs you, the evidence and tool calls for each run (Replay Theater), and the inventory. An API and MCP server give
  shell agents the same view.

This repo holds the hub (`hub/`, `sql/`, `tools/`), the health check spec (`health/`), the **Syndex**
Android app (`android/`) and the **tdgs Status** app for the public status page (`status-android/`).

## See it in use

![Syndex Overview with an incident Inbox and a repair waiting for approval](docs/images/overview.png)

*The Overview puts decisions first. Screenshots use a fictional installation and example addresses.*

When a check fails, open its Inbox item and send Dispatcher. It can read the failing check, follow dependencies
in the CMDB, inspect logs and service state, and run bounded SSH diagnostics through the shared read-only guard.
Open Replay to see what the investigation found. An enrolled repair can appear under **Waiting for approval**.
When evidence requires a blocked diagnostic, the incident can carry a script for operator review.

Use the [Operator desk](docs/OPERATOR-DESK.md) to review coverage gaps, overdue probes, and recent incidents, or
collect a filtered handoff for another operator.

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
    agents[Native agents and scheduler]
  end
  db[(PostgreSQL<br/>Syndex schema)]
  worker[Worker host<br/>agents-cmdb-*.timer<br/>health, discovery, patching]
  jump[Jumphost<br/>topology timer]
  hosts[Your hosts]
  llm[LLM endpoint and SearXNG]
  opt[Optional sources: Wazuh,<br/>Matrix + hookshot, Traefik, Proxmox / PBS]

  web --> hub
  app --> hub
  sh --> hub
  hub --> agents
  hub <--> db
  agents <--> db
  agents --> llm
  agents -->|forced-command SSH gate| jump
  jump -->|ssh agent@host| hosts
  worker -->|private routes and lab token| hub
  worker -->|read-only probes| hosts
  opt --> hub
```

The hub and its native agents share PostgreSQL for scheduling, incident state, and execution history. The worker
runs health checks and discovery. Agent SSH goes through the jumphost's forced-command gate.

## Features

- **Inbox and approvals**: one queue of what needs you, with evidence, dispatch, mute, snooze and bulk actions; repair
  plans show target, evidence, exact command, precondition, verification and rollback before you approve them.
- **Replay Theater**: every agent run replayed step by step, tool call by tool call.
- **CMDB**: servers, guests, services and routes with typed relationships, topology, blast radius, gaps and history;
  kept current by discovery, the Scout and the Overseer's patrol.
- **Service monitor**: typed health checks (`http`, `tcp`, `tls`, `dns`, `container`, `systemd`, `disk`, `backup`,
  `artifact`, `inventory`, `patches`, `certs`) declared in TOML. The worker runs checks at their configured
  intervals and records uptime history and `INC-H` incidents. Eligible incidents can dispatch automatically.
- **Patching**: pending security updates, reboot flags, kernel drift, TLS expiry; a weekly patch agent that snapshots,
  upgrades, re-checks and rolls back.
- **Automatic repair** for standard templates on enrolled hosts: starts and restarts under three switches, or an
  opt-in to repeat verified Dispatcher fixes before investigating a matching health incident. A Dispatcher report
  can wait for a recovery it expects, and propose a monitoring correction as a one-click approval.
- **Incident grouping** correlates failures around a Proxmox node reboot, stopped guest, or lab-wide outage so the
  Inbox can show the shared event while preserving individual checks.
- **Wazuh CVE triage** with shortcuts that need no LLM run, CVE research, mitigation plans and patch rechecks.
- **Public status page** with agent-written incident updates, and an Android app for it.
- **API and MCP server** with read/write tokens and an audit log, so coding agents can work the same queue.
- **Android app** with approval notifications, a watchdog and the full CMDB.
- Notifications through the apps, ntfy or Pushover; maintenance window; accounts with admin and viewer roles.

## Requirements

| | component | notes |
|---|---|---|
| required | PostgreSQL 13+ | holds the Syndex schema (`sql/`), accessed by the hub |
| for AI runs | OpenAI-compatible LLM endpoint | chat models for the agents; the hub's `/v1` gateway can sit in front |
| for web research | SearXNG | CVE lookups and vendor advisories; included in the one-host Compose stack |
| for agent SSH | a jumphost with SSH to your hosts | agents connect as `agent@<host>` through it |
| required | Docker (Compose) | runs the hub container (or the whole stack: `deploy/`) |
| required | Python 3.11+ | tools and the CMDB worker (`tomllib`) |
| development | Node.js | frontend syntax checks and archived guard parity tests |
| optional | Wazuh | security alerts and vulnerability findings |
| optional | Matrix + hookshot | chat agent |
| optional | Traefik | route discovery, route health checks, TLS expiry |
| optional | Proxmox VE / Proxmox Backup Server | guest inventory, topology, snapshots for patching, backup checks |
| optional | ntfy, Pushover | notifications |
| optional | an MCP gateway | extra tools for the Assistant and chat agent |

## Quick start

For one Docker host, use the [Compose guide](deploy/README.md). For an existing PostgreSQL server or a separate
worker host, use the [split installation guide](docs/SETUP.md). Both use the hub's native workers. Start your
private configuration with `cp -r site.example site`, fill in `site/syndex.toml`, and enroll the worker and any
optional agent integrations you want to use.

## Web version

General settings displays the web version in the format `v00.000.000`. Bump the version in
[`hub/static/settings.html`](hub/static/settings.html) when releasing a web update.

- Small changes increment the right group, for example `v00.000.001` → `v00.000.002`.
- Major changes increment the middle group and reset the right group, for example `v00.000.002` → `v00.001.000`.
- Major version upgrades increment the left group and reset both groups to its right, for example `v00.001.000` → `v01.000.000`.

## Site data (public repo, private values)

[`syndex-app`](https://github.com/icewall905/syndex-app) is the public source repository. Publish generic source,
tests and examples only. Use documentation ranges such as `192.0.2.0/24` and example domains in tracked files.
Keep real hostnames, addresses, inventory, workflow exports and IDs, tokens, configuration, logs and deployment
notes on your internal infrastructure. Keep them out of commits, issues, pull requests, CI and release assets.

Create your ignored site directory with `cp -r site.example site`. Run deployment tools from a trusted checkout
with your private `site/` configuration. They send changes directly to the configured internal hosts.
A push to GitHub publishes source and runs CI. Deployment is a separate operator action. See
[Day to day](docs/SETUP.md#day-to-day) for the commands.

| `site/` path | what |
|---|---|
| `syndex.toml` | every installation value: hosts, URLs, networks, protected hosts, LLM backends (`tools/siteconf.py` reads it) |
| `sql/` | site-specific SQL seeds, applied after the schemas by `tools/deploy.sh sql` |
| `health/checks/*.toml`, `health/route_overrides.toml` | your health checks ([health/README.md](health/README.md)) |
| `cmdb/` | CMDB handoffs, coverage and reconciliation notes |
| `CLAUDE.md`, `DEPLOY.md` | notes for you and your coding agents about this one installation |
| `values.tsv` | optional: `kind<TAB>real<TAB>example` map, for maintainers who publish from their own lab |

Without `site/`, tools fall back to `site.example/syndex.toml`, so a fresh checkout runs against example addresses.

`values.tsv` is for people who develop Syndex against a real lab while keeping the repo public: with it present,
`tools/sitevals.py run CMD` mirrors the repo into `.site-build/` with the real values put back and runs `CMD` there,
and the lab tools (`deploy.sh`, `preview.py`, `health.py`, `ro_probe.sh`) do that by themselves. `python3 tools/sitevals.py check` fails if a real value is in any tracked file.

## Layout

| path | what | goes live via |
|---|---|---|
| `hub/server.py` | stdlib Python server: static files, sign-in, API, MCP, native agents and PostgreSQL API | `tools/deploy.sh server` |
| `hub/static/` | the pages (overview, history, agents, Wazuh, CMDB, service health, incidents, status, Kuma history), `common.js/.css`, `replay.js` | `tools/deploy.sh static` |
| `hub/docker-compose.yml` | the hub's Compose project (`hub.compose_dir` on the hub host) | by hand |
| `sql/*.sql` | schema and functions: agents, Wazuh, incidents, CMDB, health, patching, Overseer, Scout, status, API; `kuma_agent.sql` keeps the shared repair gate and Kuma history | `tools/deploy.sh sql [file]` |
| `archive/` | historical n8n workflows, builders, tools and parity fixtures | — |
| `deploy/` | optional all-in-one Compose stack (`deploy/up.sh`) | `deploy/up.sh` |
| `site.example/` | template for your private `site/` (`syndex.toml`, example health checks, `sql/` and agent notes) | `cp -r site.example site` |
| `tools/siteconf.py` | reads `syndex.toml` for tools, worker and hub | — |
| `tools/deploy.sh` | `init`, `sql`, `static`, `server`, `worker`, `health`, `src` | — |
| `tools/leakscan.py`, `tools/sitevals.py` | leak guards for the public repo | pre-commit, CI |
| `tools/cmdb_worker.py`, `tools/health_engine.py`, `tools/patch_agent.py` | health, discovery, patch worker on the worker host | `tools/deploy.sh worker` |
| `tools/topology_refresh.py` | topology edges (datastores, routes, MACs), runs on the jumphost | by hand |
| `tools/health.py` | `validate` / `test [--remote]` / `worklist` / `status` / `sync` for check authors | — |
| `tools/ro/syndex-ro`, `tools/ro_probe.sh` | read-only SSH probe (container and unit state) on hosts | `tools/ro_probe.sh --apply` |
| `tools/agent_account.sh` | `--check` / `--apply` the `agent` login account on hosts | by hand |
| `tools/systemd/` | timers and services for the worker, jumphost, restore test and watchdog | `deploy.sh worker` / by hand |
| `health/` | health check spec and examples | — |
| `android/`, `status-android/` | the two Android apps ([android/README.md](android/README.md), [status-android/README.md](status-android/README.md)) | GitHub Actions releases |

## Working on it

```bash
tools/install-hooks.sh                  # pre-commit: tools/leakscan.py on staged files + tools/sitevals.py check
python3 tools/leakscan.py               # whole repo (also runs in CI: .github/workflows/public-check.yml)
tools/preview.py                        # hub on http://127.0.0.1:9458 using SYNDEX_DB_DSN, no sign-in
```

Tests:

```bash
node archive/n8n/wazuh_guard_test.js
node archive/n8n/wazuh_mitigation_selftest.js
python3 tools/health_selftest.py
python3 tools/health.py validate --offline
python3 tools/patch_agent_selftest.py
PSQL="psql -h localhost -U postgres -d syndex_test" tools/sql_selftest.sh   # sql/ on an empty database, twice
node archive/n8n/agent_fix_plan_test.js | psql -X -q -f -     # against a test database; every row pass = t
```

Preview reads and writes go to the configured PostgreSQL database. Day-to-day commands are in
[docs/OPERATIONS.md](docs/OPERATIONS.md#working).

## Documentation

| doc | what |
|---|---|
| [docs/SETUP.md](docs/SETUP.md) | installing Syndex from scratch |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | how it works and how to run it: deploy, worker, agents, approvals, patching, backups, API/MCP, accounts |
| [docs/OPERATOR-DESK.md](docs/OPERATOR-DESK.md) | installation preflight, inventory and probe review, filtered exports, and shift handoff |
| [docs/N8N_EXIT_PLAN.md](docs/N8N_EXIT_PLAN.md) | historical migration and rollback record |
| [AGENTS.md](AGENTS.md) | instructions for coding agents installing or working on Syndex |
| [health/README.md](health/README.md) | health check spec |
| [android/README.md](android/README.md), [status-android/README.md](status-android/README.md) | the apps |
| [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) | contributing, reporting vulnerabilities |

---

© 2026 TDGS Studios · MIT License ([LICENSE](LICENSE))
