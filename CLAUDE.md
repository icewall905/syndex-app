# CLAUDE.md — Syndex (hub + Android apps)

Syndex = syndicate (AI agents keeping the infrastructure in order) + index (CMDB, the complete overview), by TDGS Studios.
Read `README.md` (layout), `docs/OPERATIONS.md` (how each part works) and, for a new install, `AGENTS.md`.
Installation-specific context (real hosts, deploy notes, personal rules) lives in the private `site/` repo and
loads through the gitignored `CLAUDE.local.md` link (`site/DEPLOY.md`). Without it, work generically.

## Rules
- **Public source: `icewall905/syndex-app`.** Push only generic code, tests and documentation. Keep hosts, checks,
  notes, SQL seeds, live workflow copies and n8n IDs in ignored `site/` or on the internal hosts. Never commit a real address, domain, name,
  token or n8n id here: use example values (README: Site data) and new installation values become keys in
  `site.example/syndex.toml` read through `tools/siteconf.py` / `site()` in server.py. The pre-commit hook
  (`tools/install-hooks.sh`) runs `tools/leakscan.py` + `tools/sitevals.py check`; never bypass it.
- **Live inspection.** Read the Syndex runbook, wiki and CMDB before working on an installation. Check
  deployment drift with `tools/deploy.sh preview`. Record approved live changes in Syndex.
- Publish source through GitHub. Run approved deployments directly from the trusted checkout to the internal
  hosts in `site/`. Report which components were deployed and verified.
- SQL is idempotent (`CREATE OR REPLACE`, `IF NOT EXISTS`) and goes live the moment it is applied.
  `LANGUAGE sql` functions are validated at creation; plpgsql only at call time — call them after.
- Hosts come from the site config (`hub.ssh`, `worker.ssh`, `db.ssh`, `jumphost.ssh`); `tools/deploy.sh` uses them.
- Only the hub's own container (`hub.container`) may be restarted freely. Never restart
  n8n, hookshot, traefik or Postgres without asking.
- No AI attribution trailers in commits.
- Don't click-test in the browser pane at length: every click prompts the user. Verify through
  the API (`POST /api/action`, `/api/view/...` via preview) and keep browser checks short.

## Health checks
- Checks live in `site/health/checks/<ip>.toml` (spec `health/README.md`), never edited in the DB. `tools/health.py validate`,
  `test <entity> [--remote]`, then `tools/deploy.sh health`. Engine `tools/health_engine.py`, self-test `tools/health_selftest.py`.
- Typed checks own a CI's `lab_cmdb_health` row (worst check wins); the legacy TCP `details.port` check only runs for CIs
  without one. KPI tiles and the health list both use `lab_health_cis()`.
- Traefik routes: `tools/route_checks.py` regenerates the route block of `site/health/checks/<internal traefik>.toml`
  (overrides in `site/health/route_overrides.toml`). New INC-H incidents auto-dispatch (`lab_health_auto_dispatch`).
- Container/systemd checks need `syndex-ro` v2 on the host (`tools/ro_probe.sh --check/--apply`).

## Native agents
- The hub uses PostgreSQL for agent schedules, claims and Replay. Entry points are in `hub/server.py`,
  `hub/native_agents.py`, and the corresponding `sql/` modules. Matrix and Wazuh have dedicated Python modules.
- Use `archive/n8n/` and `archive/tools/` to inspect historical workflow behavior and run comparison tests.
- `deploy/` contains the all-in-one Compose stack. Its database initializer reads `SQL_FILES` from `tools/deploy.sh`.

## Code traps
- Static pages share global scope; theater functions are prefixed `th*`. Scripts load
  `common.js` then `replay.js` then the page script.
- `[hidden]` loses to a class `display:` rule — add `.x[hidden]{display:none}` (the `.nrpop` bug).
- Tool args are often `{query:"<json string>"}`: unwrap with `toolLabel` (JS) / `lab_tool_args` (SQL).
- KPI tiles must count with the same predicate as the list they link to (agent runs:
  `agent_ran OR status IN ('error','crashed')`; Kuma virtual filters mirror `kuma_stats`).
- Every number in the UI links to the list behind it; keep it that way.
- Hash state: pages use `#f=`, History uses `#agent=&period=&f=&q=`; `openTheater` saves and
  restores the previous hash.
- Sign-in: cookie `agents_session` = `b64(user).exp.ver.HMAC` (key from AUTH+LAB_TOKEN; old `exp.sig` = owner);
  accounts in hub `data/users.json`, roles admin/viewer (viewer POSTs → 403); basic auth works for all;
  API returns 401 JSON, pages 302 to `/login`. Preview has no sign-in (acts as owner). The browser pane can't do basic-auth prompts.
- Auto-approved repair templates: `hub/repair_templates.py` and `kuma_auto_policy` must produce and accept the same text.
  Run `tools/repair_templates_test.py` and `tools/sql_selftest.sh` against a test database.

## Android apps
- `android/` (Syndex app) and `status-android/` (status.example.net app) build in GitHub Actions
  (`.github/workflows/`); see each README. They talk to the hub API, so a hub API change may need an app change.
