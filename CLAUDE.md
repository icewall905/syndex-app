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
- **Live inspection.** For work on deployed components, use the internal runbook and run `tools/pull.sh`
  from a trusted checkout when you need to check deployment drift. Workflows (Matrix, Wazuh agents) are edited in n8n too — work from `site/n8n/live/`, then
  publish with `tools/sanitize_workflow.py --live`.
- Publish source through GitHub. Run approved deployments directly from the trusted checkout to the internal
  hosts in `site/`. Report which components were deployed and verified.
- SQL is idempotent (`CREATE OR REPLACE`, `IF NOT EXISTS`) and goes live the moment it is applied.
  `LANGUAGE sql` functions are validated at creation; plpgsql only at call time — call them after.
- Hosts come from the site config (`hub.ssh`, `worker.ssh`, `db.ssh`, `jumphost.ssh`); `tools/deploy.sh` uses them.
- Only the hub's own container (`hub.container`) may be restarted freely. Never restart
  n8n, hookshot, traefik or Postgres without asking.
- Push workflows over REST (`tools/push_workflow.py`, `--diff` first), never CLI import. Workflow/credential refs are
  `@@wf:name@@` / `@@cred:key@@` (n8n/n8nids.py), resolved from `site/n8n/ids.json`.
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

## Workflow builders
- `n8n/lab_build.py` (no args) reproduces the live `labagent-hub`, `labagent-dispatcher`, `lab-ssh-guard`,
  `syndex-overseer`, `syndex-status`, `syndex-assistant`, `syndex-wiki` exactly (`push_workflow.py --core --dry --diff` → same for the core workflows).
  `syndex-scout` live is NEWER than the builder (edited in n8n): port the live changes before pushing it.
  Edit the builder, rebuild, push `n8n/generated/*.json`. Inputs: `n8n/inputs/` (sanitized).
- `n8n/wazuh_build.py` builds only `wazuh-ssh-guard` (the read-only guard behind every agent's ssh_check);
  its Guard code is `n8n/wazuh_guard.js` - run `node n8n/wazuh_guard_test.js` after editing it.
- No builder: `wazuh-alert-agent`, Matrix chat agent, `syndex-scout-watch`, `ssh-jumphost-tool`.
  Source = `site/n8n/live/` (edit in n8n, `tools/pull.sh`), public copy = `n8n/workflows/` (`tools/sanitize_workflow.py --live`).
  Assistant hub side is `assistant_*` in server.py.
- Uptime Kuma is retired: the health checks are Syndex's own service monitor. `kuma-troubleshooter` stays inactive;
  `kuma_*` SQL/actions remain for history and the shared repair gate (`kuma_gate`, `kuma_auto_policy`).
- `deploy/` is the optional all-in-one Compose stack (`deploy/up.sh`); `deploy/init-db.sh` reads `SQL_FILES` from `tools/deploy.sh`.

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
- Task runner (n8n Code nodes) has no `URL` / `URLSearchParams`.
- Auto-approved repair templates: `templatePlan` (JS) and `kuma_auto_policy` (SQL) must produce/accept identical text;
  run `node n8n/agent_fix_plan_test.js | ssh <db.ssh> ...` (docs/OPERATIONS.md "Automatic repair") after editing either.

## Android apps
- `android/` (Syndex app) and `status-android/` (status.example.net app) build in GitHub Actions
  (`.github/workflows/`); see each README. They talk to the hub API, so a hub API change may need an app change.
