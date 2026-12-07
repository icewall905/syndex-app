# AGENTS.md — setting up and working on Syndex with a coding agent

For Claude Code, Codex, Cursor, Aider and similar agents. A human should read [docs/SETUP.md](docs/SETUP.md) instead.
It has the same steps with more explanation.

Syndex = syndicate + index: a group of native AI agents that keep a homelab in order, plus a CMDB that gives the
complete overview. `icewall905/syndex-app` is the public source repository. Push only generic code, docs and
fixtures. Keep real site data in ignored `site/` and host-local configuration. Read the ignored `AGENTS.local.md`
or `site/DEPLOY.md` when present. Run approved deployments directly against the targets in the private configuration.

## Ground rules (always)

1. **Nothing installation-specific goes into a tracked file.** Real addresses, domains, names, tokens, n8n ids
   and check definitions go in `site/`. Code and docs use example values: `192.0.2.0/24`, `198.51.100.0/24`,
   `203.0.113.0/24`, `example.net`, owner "Robin". Before every commit, run:
   ```bash
   python3 tools/leakscan.py && { [ ! -f site/values.tsv ] || python3 tools/sitevals.py check; }
   ```
   `tools/install-hooks.sh` makes git run this for you. Never bypass it with `--no-verify`.
2. **Never put a secret in a file you did not create for that purpose.** Secrets go in: the hub `.env` (on the hub
   host), `/etc/agents-cmdb/worker.env` and `health.env` (worker host).
   Ask the human to type secrets in themselves where possible. Never echo a secret back.
3. **Ask before changing a running system unless the operator has already granted approval for that scope.**
   Check the private deployment runbook for standing approvals. For changes that still require approval, show
   the command and its target first. Examples include applying SQL, `docker compose` on the hub host, pushing or
   activating n8n workflows, and installing accounts or keys on hosts.
   Read-only checks (`--dry`, `--check`, `--diff`, `validate`) need no permission.
4. **Never restart shared services** (n8n, Postgres, the reverse proxy, Matrix/hookshot) without an explicit yes.
   The hub's own container (`hub.container`) is fine to restart.
5. **Verify after every phase** with the check listed there. Report the result truthfully, including failures.

## What to ask the human first

Collect these before you start. Write them into `site/syndex.toml`, never into tracked files:

- the hub host, database host, worker host and jumphost (SSH targets the workstation can reach as root)
- the database name to use (a new database is fine)
- the LLM endpoint (OpenAI-compatible), and the SearXNG URL
- the networks and domains Syndex may watch (`site.networks`, `site.domains`)
- which optional parts they want: Wazuh, Matrix, Traefik, Proxmox/PBS, ntfy, the Android apps
- whether one Docker host should run everything (`deploy/up.sh`, deploy/README.md) instead of phases 3 and 8
- their name for the agents to use (`site.owner`)

## Phases

Each phase lists its commands and the check that proves it worked. Stop and report if a check fails.

| # | do | check |
|---|---|---|
| 1 | `cp -r site.example site`; `git -C site init`; fill in `site/syndex.toml`; `tools/install-hooks.sh` | `python3 tools/siteconf.py path` prints `site/syndex.toml`; `python3 tools/siteconf.py env` shows their hosts |
| 3 | **ask**, then `tools/deploy.sh init`; the human puts the printed tokens, database connection and login in the hub `.env`; **ask**, then `docker compose up -d --build` on the hub host | `curl -s http://<hub>:9457/healthz` → ok |
| 5 | the human signs in, sets LLM backends and ntfy on Settings | an agent run appears under History within minutes |
| 6 | optional feed: Wazuh integration (docs/SETUP.md §6) | a test alert reaches the Inbox |
| 7 | **ask**, then the agent key on the jumphost + `tools/agent_account.sh --apply` | `tools/agent_account.sh --check` → every host answers `root` via sudo |
| 8 | the human writes `/etc/agents-cmdb/worker.env`; **ask**, then `tools/deploy.sh worker`; ro_key + `tools/ro_probe.sh --apply` | `ssh <worker> systemctl list-timers 'agents-cmdb-*'` lists the timers; `journalctl -u agents-cmdb-health` shows runs |
| 9 | write `site/health/checks/<ip>.toml` with the human (format: health/README.md) | `python3 tools/health.py validate`; `tools/health.py test <entity>`; then **ask**, `tools/deploy.sh health` |
| 10 | optional Android apps: the human sets the repo variables and secrets (android/README.md) | the CI run publishes an APK |

If the operator versions private site configuration, use the internal site repository. Keep credentials on the
target hosts or in n8n credentials. Keep private site data out of public commits, issue text, CI and release assets.

## Working on the code later

- Read [README.md](README.md) (layout) and [docs/OPERATIONS.md](docs/OPERATIONS.md) (how each part works) first.
- A new installation value means a new key in `site.example/syndex.toml`, with a comment and an example value,
  read through `tools/siteconf.py` (tools) or `site()` (hub/server.py). Never use a literal.
- Agent behavior lives in `hub/` and `sql/`. Historical workflow references and comparison fixtures are
  in `archive/n8n/`.
- Tests include `tools/matrix_native_test.py`, `tools/ssh_guard_test.py`, `tools/health_selftest.py`,
  `tools/health.py validate --offline`, and `tools/sql_selftest.sh` against a disposable database.
- Editing a file here changes nothing live. Say what you deployed and what you did not.
