# Syndex n8n exit plan

Goal: Syndex (hub + PostgreSQL + host timers) runs every Syndex agent and workflow. n8n keeps no Syndex
workflow, webhook or credential. This is a plan; each cutover below needs the operator's approval before it goes live.

Status (inventory of 2026-12-05):

- Native already: **Status**, **Overseer**, **Wiki** (hub native scheduler, `lab_native_schedule`), **Scout Watch**
  (jumphost timer → `/internal/scout-watch`, `scout.watch_runtime = native`), **health checks** (worker timer →
  `/internal/health`), Assistant **read-only** and **wiki edit** chat modes (`SYNDEX_NATIVE_ASSISTANT=1`). Their n8n
  copies are inactive and kept for rollback.
- Still in n8n: everything in the inventory table below.

## Inventory

| workflow | what it does | triggers | called by | native today |
|---|---|---|---|---|
| `labagent-hub` | collector: reads n8n executions into `lab_activity`, starts queued Dispatcher runs, queued Wazuh fixes and late-approved plans; webhooks `labagent-view`, `labagent-action`, `labagent-live`, `labagent-cancel` | every 2 min + 4 webhooks | hub (`/api/lab/live`, cancel of n8n runs); **CMDB worker timers** (`discover`, `sweep`, `patch_agent`) and the jumphost **topology timer** through `labagent-view` / `labagent-action` (`N8N_BASE`, default `n8n.url` + `/webhook`); hub view/action only without `SYNDEX_DB_DSN` | view/action go direct to SQL when the hub has `SYNDEX_DB_DSN`; native runs have their own live/cancel (`native_execution`) |
| `labagent-dispatcher` | investigates an Inbox item: LLM agent with `ssh_check` / `service_state`, writes the analysis, requests a repair plan, retry agent | sub-workflow of the collector (queue) | `lab_action('dispatch')` → queue → collector; Wazuh fix queue | none |
| `lab-ssh-guard` | the only path that changes a host: plan approval gate (`kuma_gate`, `kuma_auto_policy`, `templatePlan`), runs approved scripts over SSH, asks the judge | sub-workflow | Dispatcher, Wazuh agent, Assistant `ssh_change`, Matrix agent `ssh_change`, collector "Run Late Plan", `wazuh-ssh-guard` | none |
| `wazuh-ssh-guard` | read-only SSH guard (`n8n/wazuh_guard.js`: ALLOW, HARD_DENY, CHANGING, ROOT_HOSTS), audit row per call | sub-workflow / AI tool | every agent's `ssh_check`, Scout sweep | none (Scout Watch has its own fixed command set on the jumphost) |
| `syndex-judge` | LLM safety judge for blocked read-only commands (and, per `judge` setting, waiting ones) | sub-workflow | both guards | none |
| `SSH_jumphost_tool` | raw SSH execute on the jumphost | sub-workflow | `lab-ssh-guard`, Wazuh "Inspect container"; may have non-Syndex callers (check before unpublishing) | none |
| `syndex-assistant` | default ("say") Assistant chat mode: LLM agent with `ssh_check`, `ssh_change`, fallback model | webhook `syndex-assistant` | hub `assistant_*` when the chat mode is neither `read_only` nor `wiki_edit` | read-only and wiki edit modes (`assistant_readonly`, `sql/assistant_native.sql`) |
| `syndex-scout` | nightly network sweep (nmap through `wazuh-ssh-guard`), `lab_scout_ingest`, AI polish, `lab_scout_apply` | every 15 min (asks `lab_scout_start`), webhook `syndex-scout` (Run now) | hub `scout_run` action | Scout Watch only. **Live copy is newer than `lab_build.py`**: port the live graph, not the builder |
| `wazuh-alert-agent` | Wazuh alert intake + LLM analyst, investigator, retry analyst, CVE research fetch, plan requests; `wazuh-agent-stats` (`wazuh_stats()`), `wazuh-agent-action` (`wazuh_action()` then optional investigator / re-analyse), hourly digest (`wazuh_hourly()`), snooze claims (`wazuh_claim_snoozed()`) | webhook from the Wazuh manager integration, hourly, every minute, 2 API webhooks | Wazuh manager; hub `/wazuh/api/*`, MCP `wazuh_*` tools, collector queued fix | SQL functions already hold the state; LLM steps are n8n only |
| Matrix chat agent (`Matrix-agent-webhook`) | chat in the homelab Matrix room: LLM agent with `ssh_check`, `ssh_change`, Qdrant memory tools, typing indicator, reply through hookshot | webhook from hookshot | Matrix users | none |
| `save-to-qdrant`, `tool-ha-delete-from-qdrant` | Qdrant memory tools | sub-workflow | Matrix chat agent **and non-Syndex home agents** | out of scope: shared with other agents, stays in n8n |

Inactive, kept for rollback: `syndex-status`, `syndex-overseer`, `syndex-wiki`, `syndex-scout-watch`; retired:
`kuma-troubleshooter`. Not Syndex (no Syndex caller found): `llm-crosstalk-alert` (webhook → Matrix, send node
disabled), the older `SSH_jumphost` and generic "Homelab" tool workflows; confirm their owners before touching them.

### Callers outside n8n that must move

- **CMDB worker timers** (worker host) and **topology timer** (jumphost) call `labagent-view` / `labagent-action`
  through n8n. Only the health timer already uses the hub (`SYNDEX_HEALTH_HUB` → `/internal/health`).
- **Hub** `server.py`: `n8n()` for `labagent-live`, `labagent-cancel`, `wazuh-agent-stats`, `wazuh-agent-action`,
  `syndex-scout` (Run now), `syndex-assistant` (say mode), `syndex-overseer` (fallback without `SYNDEX_DB_DSN`),
  and `labagent-view` / `labagent-action` (fallback without `SYNDEX_DB_DSN`).
- **External senders**: the Wazuh manager integration (alert webhook) and Matrix hookshot (chat webhook).
- **Android apps** talk only to the hub API; no endpoint change. UI text mentions n8n (`WorkingAgents.kt` cancel
  dialog, `Text.kt` crashed explanation, trigger rows from `meta.webhooks`): reword when the last agent moves.
- **SQL** comments and the protected-name regexes mention n8n as a protected service; keep the regexes (n8n stays a
  lab service for other agents).

## Missing native foundations

Every remaining agent needs SSH. Build these first; each has its own shadow phase.

1. **Worker endpoint** `/internal/labagent-view` and `/internal/labagent-action` on the hub, same authentication as `/internal/health`
   (worker token + allowed source IP), so the timers stop calling n8n.
2. **Read-only SSH executor.** Port `n8n/wazuh_guard.js` to a Python module used by the hub (ALLOW, HARD_DENY,
   CHANGING, ROOT_HOSTS from `ssh.root_hosts`, nmap rules). Reuse `wazuh_guard_test.js` cases as a shared vector file
   so both implementations run the same tests until n8n is gone. Where it runs is a decision for the operator:
   - (a) the hub opens SSH to the jumphost with a dedicated key whose `authorized_keys` entry forces a gate script that
     re-checks the command (two independent checks, low latency); or
   - (b) a jumphost runner claims command rows from PostgreSQL through a hub `/internal` endpoint (no new key on the
     hub, adds polling latency to every tool call).
   **Decided: (a)**, hub key + forced gate. Every call keeps writing the same audit rows as today (`wazuh_ssh_*` / guard audit).
3. **Safety judge** as a native LLM role (`judge`) through `llm_acquire`, same prompt and verdict schema as
   `syndex-judge`.
4. **Change executor** replacing `lab-ssh-guard`: plan rows, `kuma_gate`, `kuma_auto_policy` and the judge stay in
   SQL; the hub runs only approved scripts. `templatePlan` moves to Python and must produce byte-identical text:
   extend `n8n/agent_fix_plan_test.js` into a vector file checked by both and by `kuma_auto_policy`.
5. **Ingress endpoints** for external senders (built): `POST /hooks/wazuh-alert` and `PUT /hooks/matrix/<secret>`
   (OPERATIONS "Inbound webhooks"). They forward to the n8n workflows until items 9 and 10; repointing the senders
   moves the address to Syndex first, so the later agent cutovers need no sender change.

No change is pushed to n8n during the exit: n8n workflows are only read (as the reference for a port) and, after a
verified native cutover and the operator's approval, unpublished. Builder-vs-live drift in n8n (an old database
address in protected-host lists, a fallback model that exists only live, a Scout graph newer than its builder) is not
reconciled in n8n. Native code reads `ssh.protected_hosts` and the AI model roles from Syndex; port behaviour from the
live graph, not from the builder.

## Cutover pattern (every item)

The pattern proven by Status, Overseer, Wiki and Scout Watch:

1. **Build behind a switch.** `lab_settings['<agent>.runtime']` (absent = n8n) or a `lab_native_schedule` row.
   The standby check lives in Syndex, not in n8n: the SQL entry points the n8n workflow already calls (for example
   `lab_scout_start`, `wazuh_claim_snoozed`, the collector's dispatch queue) answer "nothing to do" once native owns
   the agent, so the n8n trigger keeps firing and does no work. Where a workflow has no such SQL entry point, the
   switch is unpublishing it, done right after the switch with the operator's approval.
2. **Shadow.** The native side runs on the same inputs with writes disabled and stores its result next to the n8n
   result (as `wiki_shadow` did). Compare for a fixed window: guard decisions identical, plan text identical,
   verdict agreement, no new errors. LLM output is compared on structure and decision, not wording.
3. **Switch** in one transaction holding `pg_advisory_xact_lock(hashtext('lab-<agent>'))`; let a run already claimed
   by n8n finish (lease or execution end) before the native timer starts.
4. **Verify** one natural tick or event in the native runtime (Agents page, `lab_activity.runtime = 'native'`,
   hub log), then ask the operator to approve **unpublishing** the n8n workflow (every retirement is approved
   separately). Keep its JSON in `site/n8n/live/` for two weeks.
5. **Rollback:** disable the native timer or flag, let its run finish, delete the switch row under the same lock
   (the SQL standby lets n8n work again), republish an unpublished workflow only if the operator asks, and confirm
   the next n8n execution. Rollback never edits a workflow.

## Order

| # | item | depends on | risk | notes |
|---|---|---|---|---|
| 1 | Worker routes `/internal/labagent-view` and `/internal/labagent-action` (built; OPERATIONS "Worker transport"); repoint `discover`, `sweep`, `patch_agent`, topology timer | — | low | switch = worker env (`SYNDEX_LAB_HUB`); rollback = unset it. No LLM, no SSH. `tools/health.py` (workstation) moves later |
| 2 | Wazuh stats and non-LLM actions direct to SQL (`wazuh_stats`, `wazuh_action`) in the hub and MCP (built: `wazuh_stats_reply` / `wazuh_action_reply`, needs `syndex_core` definer wrappers on a restricted hub role) | — | low | LLM follow-ups (`WAZUH_LLM_ACTIONS`: investigate, reanalyze, take_action, prepare_repair, approve_saved_plan, bulk) keep posting to the webhook until item 9; rollback = redeploy the previous hub |
| 3 | Read-only SSH executor + guard port, design (a) (built: `hub/ssh_guard.py`, `ssh_check`, `tools/ssh_gate.py`; OPERATIONS "Native SSH executor"; no agent uses it until 6-10) | — | high | shadow: replay the guard audit log through both guards, zero differences |
| 4 | Native safety judge (built: `safety_judge` / `judge_verdict` in the hub, used by `ssh_check`; gate checks judged commands with the lab-ssh-guard filter; the `change` kind waits for item 5) | 3 | medium | shadow verdicts on logged blocked commands |
| 5 | Change executor (`lab-ssh-guard`) + `templatePlan` port | 3, 4 | high | plan-text parity vectors; auto-approval stays off for the first week of native plans |
| 6 | Scout nightly + Run now | 3 | medium | port the **live** graph; switch `scout.runtime`; Run now goes to a hub action |
| 7 | Assistant say mode | 3, 5 | medium | make native the only mode; `ssh_change` creates plans only; remove the webhook call |
| 8 | Dispatcher | 3, 4, 5 | high | native claim replaces the collector queue; retry agent and plan request included |
| 9 | Wazuh alert agent (intake, analyst, investigator, retry, hourly, snoozes, CVE fetch) | 1, 2, 3, 5, ingress | high | Wazuh manager posts to the hub; snooze and hourly become native schedules |
| 10 | Matrix chat agent | 3, 5, ingress | medium | decide whether the Qdrant memory tools stay (call Qdrant directly) or go |
| 11 | Collector, cancel and live webhooks (`labagent-hub`) | 6–10 | medium | with no n8n agent left the collector has nothing to read; remove n8n polling and queue starts |
| 12 | Unpublish (operator approval) `wazuh-ssh-guard`, `lab-ssh-guard`, `syndex-judge`, `SSH_jumphost_tool` (if no other caller) | all | low | check callers in n8n first |
| 13 | Cleanup | 12 | low | drop `n8n()` and `N8N_BASE` paths, the overseer webhook fallback, builders and `push_workflow.py` → archive, Android wording, docs |

Items 1 and 2 can start now and are independent. Items 3–5 are one track; agents 6–10 follow it in order of
blast radius, with one agent in shadow at a time.

## Status

- **Done and live:** ingress (Wazuh and Matrix senders post to the hub), items 1–4. The native `ssh_check` (guard,
  safety judge, jumphost gate) exists but no agent calls it yet: agents switch to it in items 6–10.
- **Checks for items 3–4:** `tools/ssh_guard_test.py`, `tools/guard_shadow.py` (JS and Python guards and safety
  filters agree on every shared case and logged command), `tools/ssh_gate.py --selftest`, `tools/ssh_exec_test.py`,
  `node n8n/wazuh_guard_test.js`. `tools/judge_shadow.py` replays `kuma_judge_log` through the native judge (live only).
  First replay (42 logged decisions): where both judges answered (16), 15 agree and the native one was stricter
  once. The judge model times out often at 45 s (n8n 20 of 42, native 15 of 42), and a timeout is a deny.
- **Next: item 5**, the change executor. It needs approvals (`kuma_gate` / `kuma_poll` rows, phone approval), the
  judge's `change` kind (`safety_judge("change", ..., command_id=...)` exists), the repair-plan wrapper (no outer
  `sudo sh`, sudo shim for root hosts), `force_approval`, and a gate mode for approved commands. Until then
  `ssh_check` answers BLOCKED for approved fix runs, and for judged commands the safety filter flags.
- **Known gaps carried over unchanged (both guards agree):** the secrets rule does not match API-key files such as
  `~/.n8n-api-key`; the safety filter misses `rm -fr` (flags in that order). Fix them in both places with a vector.
- The live `wazuh-ssh-guard` in n8n is older than `n8n/wazuh_guard.js` (no read-only rules or judge flag). The native
  port follows the repo file; n8n is not updated.

## Definition of done

- `mcp__n8n list_workflows`: no active Syndex workflow; `site/n8n/ids.json` keeps only non-Syndex entries.
- `grep -n "n8n(" hub/server.py` and `N8N_BASE` in `tools/` find nothing.
- Every `lab_agent` row shows `runtime = native`; Agents, Inbox, cancel and replay work for every agent.
- An n8n outage leaves Syndex fully working (test with the workflows unpublished, not by stopping n8n).
