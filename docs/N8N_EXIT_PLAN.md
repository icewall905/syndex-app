# Syndex n8n migration record

This page preserves the original inventory, cutover stages, and rollback notes from the December 2026 migration.
Statements about pending or deployed work below describe their dated checkpoints. Current Compose and split
installations seed native runtime ownership. Follow the [installation guide](SETUP.md) and
[native worker and repair runbooks](OPERATIONS.md#native-workers-and-historical-workflows) for current operation.

## Original plan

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
| 2 | Wazuh stats and non-LLM actions direct to SQL (`wazuh_stats`, `wazuh_action`) in the hub and MCP (built: `wazuh_stats_reply` / `wazuh_action_reply`, needs `syndex_core` definer wrappers on a restricted hub role) | — | low | LLM follow-ups (`WAZUH_LLM_ACTIONS`: investigate, reanalyze, take_action, prepare_repair, approve_saved_plan) keep posting to the webhook until `wazuh.runtime = native` (item 9); bulk goes to SQL; rollback = redeploy the previous hub |
| 3 | Read-only SSH executor + guard port, design (a) (built: `hub/ssh_guard.py`, `ssh_check`, `tools/ssh_gate.py`; OPERATIONS "Native SSH executor"; no agent uses it until 6-10) | — | high | shadow: replay the guard audit log through both guards, zero differences |
| 4 | Native safety judge (built: `safety_judge` / `judge_verdict` in the hub, used by `ssh_check`; gate checks judged commands with the lab-ssh-guard filter; the `change` kind waits for item 5) | 3 | medium | shadow verdicts on logged blocked commands |
| 5 | Change executor (`lab-ssh-guard`) + `templatePlan` port | 3, 4 | high | live dry run and one synthetic systemd start verified; execution disabled after each pilot; regular repairs retain their existing path |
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

## Remaining work (check of 2026-12-06)

Syndex no longer needs n8n at runtime. Every agent runtime switch (`assistant`, `dispatcher`, `matrix`,
`scout`, `wazuh`) is `native`. The hub runs with `SYNDEX_N8N_EXIT=1`, and `server.py n8n-exit-preflight`
passes. Every dedicated Syndex workflow is unpublished. The worker and topology timers call the hub. The
following work remains before the exit is complete in source and in its records:

| # | what | why | approval |
|---|---|---|---|
| R1 | **Done 2026-12-06** (commit `b86873d`): the native work in the shared checkout is committed and pushed; it matches the deployed hub | — | — |
| R2 | **Done 2026-12-06:** the autosave checkout on the worker host is a fresh clone of this repository (the old clone tracked the legacy private repository and never received the native transport), the worker files are redeployed and the service-local override is gone. Autosave, discovery and `health.py edits` reach the hub through `SYNDEX_LAB_HUB` | — | — |
| R3 | **Done** (already live since `882ff51`): the hub and gate guards match git; the live hub refuses API-key files and flags `rm -fr` on critical paths; the gate self-test passes | — | — |
| R4 | **Done 2026-12-06.** The 11:05 CET hourly sweep ran. A tagged test with real counts went through the normal worker after the quiet sweep. ntfy acknowledged delivery at 11:57:20 CET on the first attempt. The hourly scheduling rule passed the disposable PostgreSQL self-test. | Verified by controlled live delivery | — |
| R5 | **Done 2026-12-06** (`ff51d43`): deployed PostgreSQL room memory and wiki/runbook tools. Matrix saved, recalled and deleted a temporary note in live runs `8000000000005766`, `8000000000005768`, `8000000000005771`. Wiki and runbook tools were checked locally. | — | — |
| R6 | **Done 2026-12-06:** [Syndex 1.0.97](https://github.com/icewall905/syndex-app/releases/tag/android-v1.0.97) published from `b86873d`. The signing certificate matches 1.0.59 and the published asset digest matches the local signed APK. | — | — |
| R7 | **Done in source 2026-12-06.** Removed the hub and worker n8n transports and the obsolete webhook metadata and UI. Archived the workflows and builders, updated installation and operations guides, and switched the fresh Compose setup to native agents. Production continues to use the verified native-only deployment from R5. | — | — |
| R8 | **Done 2026-12-06.** Verified that the hub's n8n dependency is retired in the CMDB and corrected the current dependencies in the N8n and Labagent Dashboard wiki pages. | — | — |
| R9 | After the two-week rollback window (about 2026-12-20), delete or archive the unpublished Syndex workflows and their credentials in n8n, and drop their entries from the private id map | n8n should keep no Syndex workflow or credential | each deletion approved |

Not Syndex work: the shared raw jumphost SSH tool, the two Qdrant helper workflows and the n8n error handler
stay published for their other callers.

## Status

- **Item 9 cutover (2026-12-06):** the Wazuh shadow matched all 11 verdicts across the valid samples,
  with zero native errors and one severity difference on a false positive. The hub was recreated with
  `SYNDEX_NATIVE_WAZUH=1` and passed readiness. `wazuh.runtime` switched to `native` at 06:12 UTC under
  the `wazuh-alert-agent` advisory lock after confirming no analysis was active. The native hourly SQL
  sweep recorded its first tick at 06:13 UTC. At cutover, the native claim discarded the digest payload,
  so that tick verifies scheduled database work only. An operator-requested reanalysis completed
  successfully with runtime `native` and a benign verdict. Natural snooze analyses then succeeded
  in History runs `8000000000005044` and `8000000000005058`. With operator approval, `wazuh-alert-agent` was unpublished and
  verified inactive through API readback. Its rollback copy remains in the private workflow archive.
  The snooze claim interrupted during Dispatcher’s hub recreation expired as `crashed`; six other
  natural snooze analyses completed successfully.
- **Item 6 live verification (2026-12-06):** the 05:30 UTC scheduled Scout run completed successfully
  with runtime `native` (History execution `8000000000004098`). With separate operator approval,
  `syndex-scout` was unpublished and verified inactive through API readback. Its rollback copy remains
  in the private workflow archive.
- **Done and live:** ingress (Wazuh and Matrix senders post to the hub), items 1–4. The native `ssh_check` (guard,
  safety judge, jumphost gate) exists but no agent calls it yet: agents switch to it in items 6–10.
- **Checks for items 3–4:** `tools/ssh_guard_test.py`, `tools/guard_shadow.py` (JS and Python guards and safety
  filters agree on every shared case and logged command), `tools/ssh_gate.py --selftest`, `tools/ssh_exec_test.py`,
  `node n8n/wazuh_guard_test.js`. `tools/judge_shadow.py` replays `kuma_judge_log` through the native judge (live only).
  First replay (42 logged decisions): where both judges answered (16), 15 agree and the native one was stricter
  once. The judge model times out often at 45 s (n8n 20 of 42, native 15 of 42), and a timeout is a deny.
- **Item 5, tested locally:** `hub/repair_templates.py` builds deterministic Docker and systemd start/restart plans.
  `tools/repair_templates_test.py` compares plan text with legacy JavaScript and checks shell syntax.
  The rollback-only PostgreSQL test checks that production policy recognizes each script, rejects additional
  content, and releases a manually approved script only once. It also checks denial and expiry.
  Native previews use the configured networks and protected hosts, and apply the stricter restart
  protected-name list to starts as well.
- **Item 5 approval dry run, tested locally:** the hub and restricted jumphost gate independently render the
  selected template and compare a fingerprint covering the host, workload, and command. The existing Approvals
  view labels it as a dry run. PostgreSQL records confirmation once and refuses expired, canceled or altered
  requests. The jumphost proves the template at review time and does not connect to the target in this mode.
  The submission endpoint is disabled by default. A disposable hub with PostgreSQL 17 exercised authenticated
  submission, the Approvals feed, confirmation, duplicate refusal and cancellation through HTTP.
- **Item 5 live dry-run pilot complete (2026-12-05):** the deployed gate logged two synthetic previews. The
  approval feed accepted one confirmation and refused a duplicate. The second request was canceled and
  could not be confirmed. The hub passed readiness and new dry-run submissions returned 404 after closure.
  The deployed code remains available for a future approved pilot.
- **Item 5 standard execution, tested locally:** the hub queues a standard Docker or systemd repair for
  manual approval. The jumphost rebuilds the exact template, claims the approval once over the private
  hub route, and opens SSH only to an enrolled workload with a pinned host key and the agent account.
  PostgreSQL verifies the claim against the approved host and fingerprint and keeps the outcome.
  A disposable hub and PostgreSQL instance exercised one successful claim and one simulated SSH execution
  through the authenticated approval path. Native execution is disabled by default.
- **Item 5 live execution pilot complete (2026-12-05):** one operator-approved start of an enrolled,
  disposable systemd unit passed over pinned SSH. The gate recorded one execution and refused reuse.
  The existing application kept the same service invocation. The fixture and temporary enrollment were
  removed, both native execution endpoints returned 404, and hub readiness passed.
- **Next within item 5:** enroll a real workload only with separate approval for that catalog entry and
  a planned maintenance action. Confirm its independent health check before widening execution.
- **Item 5 candidate check (2026-12-05):** Syndex reported zero active repair incidents. The unhealthy
  playtest container lacked an independent recovery check; the other container findings were init or cleanup
  jobs. No workload was enrolled or changed during this check.
- **Item 6 checkpoint (2026-12-05):** read the active nightly Scout graph from n8n. Its acquisition and
  parser nodes differ from the builder. The live graph combines LAN sweep output with router ARP, Kea,
  and WireGuard evidence, and uses WireGuard handshakes for overlay sightings. Added a local evidence
  parser in `hub/scout_nightly.py` and an offline replay command in `tools/scout_nightly_replay.py`.
  Both files passed Python compilation. Recent n8n execution details lacked saved sweep data. PostgreSQL
  shows nightly Scout is enabled at 01:00 UTC, with the most recent recorded run a manual run on
  2026-11-30. That manual execution and the preceding scheduled execution are no longer available via
  the n8n API (both returned Not Found). `tools/scout_nightly_parity_test.py site/n8n/live/syndex-scout.json`
  verified synthetic parser parity against the archived live graph, including mixed evidence, failures
  and guard truncation. Full-run evidence parity remains open.
- **Item 6 schedule diagnosis (2026-12-05):** n8n fired every 15 minutes before the outage. The 01:01 and
  02:01 UTC ticks returned `maintenance window`. The 02:19 UTC tick timed out on the PostgreSQL
  connection in `Due?`. A later post-recovery tick returned `not time yet`. The failed connection
  targeted the previous database host, and the archived graph uses that same Postgres credential for
  start, ingest, lookup, apply and finish. The current Syndex database still has November 30 as its
  latest nightly Scout record. Treat that history as evidence about the current database only.
  Before a shadow trial, obtain a complete observation capture from the acquisition and parser stages
  with CMDB writes disabled, then replay it through `tools/scout_nightly_replay.py`.
- **Item 6 native LAN evidence validation, tested locally:** validate each structured SSH result before
  constructing the observation payload. Require a complete nmap XML document with a successful run
  footer, counts that match the planned network and returned observations, and in-range IPv4 addresses.
  A successful scan with zero responders is valid evidence for its range. A missing, truncated, or
  failed response rejects the entire LAN payload.
- **Item 6 combined evidence preview, tested locally:** nightly Scout reuses the passive Scout Watch
  router reads and completion checks. The combined preview rejects a batch if a required router read
  fails or is incomplete. LAN-only configurations skip WireGuard, and overlay-only configurations
  require the router reads without a LAN sweep. To validate a private native capture offline, run
  `python3 tools/scout_nightly_replay.py --native < capture.json`. The capture contains `timestamp`
  (Unix seconds), `networks` (LAN CIDRs), `sweeps` (structured SSH replies in CIDR order),
  `include_wireguard` (boolean), and `router` (output strings keyed by `arp_kea` and, when requested,
  `wireguard`). The command reports counts only.
- **Item 6 one-shot capture, tested with simulated SSH:** `python3 tools/scout_nightly_capture.py
  --lan 198.51.100.0/24 --wireguard --output /tmp/scout-nightly.json` illustrates a capture with
  both LAN and overlay evidence. Use the actual LAN CIDRs from the nightly Scout plan and include
  `--wireguard` when the plan includes the overlay. The command bounds LAN targets to configured
  networks, uses the operator's configured jumphost and router SSH access, writes a new 0600 capture
  file, and prints validated counts. This reference capture does not use the hub's native executor
  or touch inventory. Live capture and native scheduler integration remain open.
- **Item 6 database ownership, tested locally:** scheduled and manual claims share
  `lab_scout_run` and the `lab-scout` advisory lock. With `scout.runtime` absent, n8n owns claims.
  When set to `native`, both legacy entry points stand by and native claims use the native execution
  ID range. A run already claimed can finish across takeover or rollback, and the once-per-night
  check uses shared history. This fences only callers using the same database. The legacy workflow's
  previous-database connection must be accounted for before cutover. The hub does not call the native
  claim yet and the production switch has not been applied.
- **Item 6 native History and cancellation, tested locally:** a native claim creates a replayable
  History row with the acquisition step. Finishing records the Scout summary and a terminal outcome.
  Lease expiry closes the History row, and cancellation through the existing run action prevents
  subsequent ingest, polish, and finish calls from accepting the canceled run. Acquisition and
  scheduling still need to call this lifecycle from the hub.
- **Item 6 deterministic execution, tested locally:** the runner accepts a claimed run and a
  complete evidence batch. Native inventory ingestion and terminal reporting commit together.
  Failed acquisition and batches below the existing minimum finish with an error before writing
  sightings. When polish is disabled or its worklist is empty, the same transaction closes the run.
- **Item 6 hub acquisition transport, tested locally:** the jumphost gate accepts a fixed Scout
  evidence source and selects the configured host and command itself. LAN sweeps are bounded by
  the configured networks. Overlay ranges use only passive WireGuard reads. Configure
  `network.scout_overlay` explicitly before deploying this transport, including an empty list on
  LAN-only sites. The hub acquisition adapter uses structured replies through its existing gated
  SSH connection.
- **Item 6 hub timer and Run now, tested locally:** the hub polls the SQL claim once a minute when
  native agents are enabled. Run now uses the same claim in manual mode and runs acquisition in
  a background thread. While n8n owns the claim, Run now uses the existing webhook. With native
  ownership, an unavailable worker yields an error before a lease is reserved. Apply updated SQL
  before deploying this hub version.
- **Item 6 native polish, tested locally:** successful ingestion stages a worklist when polish is
  enabled. The native Scout model role reads CMDB and wiki evidence within the configured call budget.
  Proposals are limited to worklist items, and the existing Scout SQL rules apply changes and preserve
  operator-authored fields. Replay shows the acquisition and polish phases. The legacy polish agent
  also used SSH diagnostics. Native polish currently uses collected inventory, CMDB and wiki evidence,
  so compare how that affects edit coverage during shadow. Live shadow and cutover remain open.
- **Item 6 hub acquisition shadow, tested locally:** run `python3 server.py scout-shadow` inside the
  hub container after deploying the updated SQL, hub and gate with operator approval. Add
  `--legacy-stdin` and pipe a private n8n export through stdin for comparison. The command reads the
  current legacy plan and exercises the native acquisition transport without claiming a run or writing
  inventory. It prints per-source counts, address/source overlap and acquisition time. The comparison
  reports retained legacy evidence loss and checks parser agreement on identical saved input.
  Overlap across separate acquisitions can vary with device availability.
- **Item 6 proposal-only polish shadow, tested locally:** use `python3 server.py scout-shadow
  --legacy-stdin --polish-only` in the hub container with an export retaining the Ingest, Build Prompt,
  and Parse edits stages. The native Scout model receives the saved worklist and its call budget,
  and can read current CMDB and wiki evidence. The report compares action, target and edited-field
  counts without outputting proposal text, reading targets over SSH, or applying edits. Matching
  targets measure edit coverage. The legacy and native wording and live lookup context may differ.
  Production acquisition and polish shadow runs remain open.
- **Item 6 Agents and collector handoff, tested locally:** the overview, agent detail and working
  header show active native runs from the Scout lease. After the ownership switch the collector
  stops polling nightly Scout. A late collector batch cannot overwrite native execution state or
  Scout metadata. Rollback restores legacy polling while any already-claimed native run stays
  visible until it finishes. Deploy the Scout SQL definitions before the lab agent definitions
  when applying just these files to an existing installation.
- **Item 6 deployment preflight, tested locally:** both Compose templates mount the nightly Scout
  and Scout Watch Python modules read-only. Server deployment copies and backs up the same modules
  it previews. An existing host-local Compose file needs these two mounts added to its current hub
  service, then a recreation of that service to apply the mount changes. A container restart alone
  cannot add mounts. The existing restricted hub role passed a disposable database rehearsal for
  reading the shadow plan, claiming and recording a native run through `lab_action`, and being denied
  direct Scout table access. A live shadow deployment still needs approval and a scoped file review
  because this checkout also contains repair and other changes.
- **Item 6 production preflight (2026-12-05):** the hub container mounts neither Scout module.
  PostgreSQL still defaults to n8n ownership, has no running Scout row at the time of the check,
  and lacks the native claim, polish and shadow entry points. The existing jumphost gate has the
  Scout Watch module but lacks the fixed nightly mode and its three routing settings. A shadow
  deployment therefore needs the Scout database definitions, the hub modules and two read-only
  mounts, and the gate code and additive Scout configuration. Reuse the existing gate key and
  known-hosts file. Leave the ownership setting absent until a separate cutover is approved.
- **Item 6 baseline diagnosis (2026-12-05):** the legacy and current databases both show the same
  November 30 manual run as their latest nightly Scout record. Recent n8n ticks retained the due
  decision but no usable acquisition or polish data was found. The legacy maintenance window
  covers the entire Scout eligibility window. The current database's maintenance window also covers
  the entire Scout eligibility window in winter. A natural tick cannot verify cutover under these
  settings. Agree on a Scout start time outside maintenance before natural-tick acceptance.
- **Item 7 local groundwork:** the Assistant's database claim recognizes a separate
  `assistant.runtime` switch for approval-mode chat. The default remains n8n. The native claim
  requires a ready worker, shares the existing interactive concurrency limit, and labels approval
  turns in Replay. A claimed turn can finish after ownership rolls back. The hub's approval-mode
  route is gated by `SYNDEX_NATIVE_ASSISTANT_SAY=1` in addition to the database switch.
  The plan-submission path independently verifies an enrolled standard
  template at the jumphost and queues at most one manual review per active approval turn. The
  request records the turn's execution ID. Approving and executing it use the existing native repair
  path. A canceled or stale turn cannot submit. Native approval chat reads CMDB and wiki evidence
  and can run guarded uptime, disk usage, failed-unit and running-container checks. Host diagnostics
  are limited to configured IPv4 networks, use the turn's SSH budget and appear in Replay. Compare
  diagnostic coverage and plan decisions with legacy chat during shadow. No Assistant shadow has
  been started. Chat and Replay retain the database-backed repair request ID after the turn ends,
  even if the model fails after submitting it. Review still happens in the existing Approvals view.
  This work is outside the Scout shadow release.
- **Item 7 saved-evidence comparison, tested locally:** `python3 server.py assistant-shadow < fixture.json`
  uses the native approval-mode prompt and model with captured tool responses. The private fixture supplies
  `text`, optional `history` entries (`role`, `text`), `evidence` entries (`view`, `value`, `result`),
  and `legacy_proposals` entries (`host`, `command`). The command returns missing evidence counts,
  agreement on whether to propose a repair, and exact host/script matches. The replay has no database
  or SSH tool transport and holds proposed repairs in memory. Prepare live-derived fixtures and run
  the model comparison after the preceding Scout shadow.
- **Item 7 production shadow started (2026-12-06):** the deployed Assistant shadow CLI replayed two
  retained n8n turns using saved evidence. The no-tool turn matched the legacy no-proposal decision.
  The diagnostic turn exceeded the native tool budget and produced no comparison. Validate bounded
  diagnostic behavior and a repair-proposal case before requesting the approval-mode cutover.
- **Item 7 candidate replay (2026-12-06):** approval mode requests one tool call at a time, tells the
  model how many calls remain, and reserves a final answer turn after four calls. The saved diagnostic
  turn completed with two evidence calls, zero misses and no proposal, matching the legacy decision.
  A synthetic enrolled-service replay matched the expected proposal exactly. Candidate code ran in a
  one-off shadow process. The live approval worker and repair executor are disabled, the live
  enrollment catalog is empty, and approval mode still routes to n8n. A live proposal-only pilot
  requires operator approval for a disposable enrollment and the worker configuration.
- **Item 7 production proposal-only pilot passed (2026-12-06):** the authenticated Assistant chat
  completed native run `8000000000004866` and returned repair request `314`. PostgreSQL recorded it
  as pending and unclaimed, then canceled it. The first attempt missed the database enrollment.
  The retry matched the temporary hub, gate and PostgreSQL enrollments. The fixture unit was absent
  and the gate used an unreachable execution claim endpoint. Cleanup restored n8n ownership,
  removed the pilot chat and enrollment, disabled both pilot flags, and passed hub readiness.
  Candidate code remains deployed in standby. Permanent approval-mode ownership is still open.
- **Item 7 permanent cutover (2026-12-06):** the hub now runs Assistant approval mode with
  `SYNDEX_NATIVE_ASSISTANT_SAY=1`, `SYNDEX_REPAIR_EXEC=1`, and `assistant.runtime=native` under
  the `lab-native-assistant` lock. The initial repair catalog has one start-only systemd template
  behind manual approval and pinned SSH. Native chat diagnostics passed (History `8000000000004888`),
  the gate preview matched, and the workload's independent HTTP check and systemd invocation passed.
  The operator separately approved unpublishing `syndex-assistant`. API readback verified it inactive
  and the private workflow archive retains its rollback copy. Rollback to n8n now also requires
  approval to republish the workflow.
- **Item 8 local queue groundwork:** `dispatcher.runtime` defaults to n8n. The collector and
  future native worker claim from the same FIFO under the existing `lab-fix-queue` lock. Switch
  ownership under that lock. An already-claimed job can finish, and neither runtime skips a queue
  head owned by the other. The native entry point reserves a native execution ID for Dispatcher
  only. Legacy Wazuh claims still use the same collector function. Native claims create History
  and Replay entries and use the existing exact-check evidence and report functions. Cancellation
  and lease expiry close the run, and the legacy report endpoint cannot update a native claim.
  The investigation worker, repair and retry stages, and live shadow remain open.
- **Item 8 investigation port, tested locally:** direct Inbox dispatches enter the shared queue under
  native ownership. The native investigator reads the exact-check evidence bundle, uses a bounded
  read-only tool loop, and retries malformed report formatting once with tools disabled. It can
  propose a typed standard repair and requires a fresh up sample before returning `not_needed`.
  The hub investigation tick can now publish the first decision and queue one verified standard
  template for manual review. A repeat with the same fingerprint returns the same request ID.
  Canceling a dispatch also cancels a repair that has not been claimed for execution. The tick
  resumes persisted repair reviews and waits for a fresh independent
  health sample after execution before reporting a health incident fixed. A missing recovery sample
  after five minutes, a denied repair, or an indeterminate outcome goes to human review. A
  definitively failed, claimed repair allows one fresh investigation and a different template
  for the same host, with separate manual approval. The optional hub loop requires
  `SYNDEX_NATIVE_DISPATCHER=1`, native agents, the SSH gate and native repair execution enabled.
  Runtime ownership still defaults to n8n. Live shadow and cutover remain open.
- **Item 8 saved-run shadow (2026-12-06):** replayed three retained n8n claim snapshots without
  claiming jobs, opening target SSH, or submitting repairs. The first two baseline replays hit the
  tool budget. The local candidate requests serial tools and summarizes sibling checks without
  their historical buckets. The candidate still hit the model deadline on two cases at the live
  deadline. The recovery case completed with a longer shadow-only deadline and returned
  `needs_human`; the saved exact check was down when n8n claimed it. The native policy also returned
  `needs_human` for a legacy agent-written repair outside the enrolled catalog. Cutover remains open.
- **Item 8 synthetic controls (2026-12-06):** the candidate reported `not_needed` with a fresh up sample
  and produced the exact expected enrolled start template for a stopped fixture. Each completed in
  three model calls and requested two unavailable supplemental reads. The replay submitted no repair
  and made no queue claims. A gated production pilot remains open.
- **Item 8 temporary production pilot passed (2026-12-06):** the candidate claimed disposable
  dispatch `171` on the live queue and completed native History run `8000000000005028` with
  `needs_human`. No repair request was created. Cleanup restored n8n ownership under
  `lab-fix-queue`, disabled `SYNDEX_NATIVE_DISPATCHER`, and verified an empty queue and hub readiness.
  The updated code remains installed in standby. Permanent ownership is still open.
- **Item 8 permanent cutover (2026-12-06):** the hub passed readiness with
  `SYNDEX_NATIVE_DISPATCHER=1`. `dispatcher.runtime=native` was set under `lab-fix-queue` with an
  empty queue. Disposable dispatch `172` completed native History run `8000000000005046` with
  `needs_human` and no repair request. The published collector still references the legacy
  workflow in its direct and queued Dispatcher nodes. SQL keeps those paths on standby under
  native ownership. With separate operator approval, `labagent-dispatcher` was unpublished and
  verified inactive. The private rollback archive was refreshed from the published graph first.
- **Item 10 Matrix ingress and reply shadow (2026-12-06):** the hub already receives Hookshot PUTs
  and forwards them to the published workflow. The new local parser and reply formatter matched five
  retained intake decisions, both accepted inputs, and both saved reply texts. A no-tools replay
  generated two nonempty replies through the configured Matrix model role. Native intake will scope
  messages to the configured room, ignore bot notices and edits, and use Matrix event IDs to deduplicate
  deliveries. The legacy graph uses a shared conversation window and explicit Qdrant save/delete tools.
  Nine retained executions included four replies and one SSH change call, with no Qdrant calls in that
  sample. Preserve the memory tool contract for Matrix and keep the shared workflows available to other
  agents. Durable event handling, conversation history, typing, reply delivery, and tool parity are open.
  The shadow sent no Matrix messages and changed no live settings or workflows.
- **Item 10 native worker candidate:** accepts Hookshot multipart events, deduplicates by event ID,
  serializes turns in PostgreSQL, and stages the reply before sending by Matrix transaction ID.
  Includes a five-turn room history, typing indication, manual standard-repair proposals, optional
  SearXNG search and native History. The bot must belong to the configured unencrypted room.
  The live hub has no native Matrix bot token or room settings. The legacy Matrix wiki tool exposes
  `wiki_save` and `howto_note`; the candidate exposes wiki and runbook reads. Those writes and shared
  Qdrant save/delete parity remain open. See OPERATIONS “Inbound webhooks” for installation and preflight.
- **Item 10 rollout decision (2026-12-06):** the operator approved going live with reduced Matrix
  functionality. The initial native release includes replies, typing, room history, read tools and
  manual standard-repair proposals. Matrix chat will temporarily omit shared Qdrant mutations and
  wiki/runbook writes. Those gaps can be completed independently of ownership cutover.
- **Item 10 live cutover (2026-12-06):** the existing typing bot passed read-only identity, room
  membership, encryption and send-permission checks. The hub passed readiness with the native
  worker enabled, then `matrix.runtime=native` was set under `lab-native-matrix`. An authenticated
  ignored event returned 202 and created no queue row. A natural room message completed native
  History run `8000000000005406`; the room contained exactly one matching bot reply. The existing
  Hookshot route stayed in place. With separate approval, `Matrix-agent-webhook` was unpublished
  and verified inactive. The private rollback copy matches the published graph.
- **Item 11 collector preflight (2026-12-06):** the shared fix queue was empty, with no recent
  running legacy executions. The current retained collector webhook calls were health autosave
  reads. The local candidate routes health CLI calls through the worker's native hub setting,
  restricts check-file sync to the configured health worker, and stops polling agents whose SQL
  owner is native. Behind `SYNDEX_NATIVE_COLLECTOR=1`, saved Replay reads PostgreSQL and cancellation
  applies to native runs. Deploy the candidate, move autosave, and verify a timer cycle before
  separately unpublishing `labagent-hub`.
- **Item 11 transport cutover (2026-12-06):** the hub serves stored Replay from PostgreSQL with
  `SYNDEX_NATIVE_COLLECTOR=1`. The native-owner polling fence left zero agents for the collector.
  The autosave worker uses a temporary service-local native transport override for its installed
  CLI. Its 10:47 CET timer run succeeded and n8n recorded zero collector webhook executions after
  the switch. No legacy runs or eligible saved late plans were active. The collector workflow
  was separately approved for retirement and verified inactive via API readback. The private archive
  was refreshed first. Stored Replay, hub readiness, and a native autosave read passed afterward.
- **Item 12 published caller check:** `wazuh-ssh-guard` has no published callers. It is the only
  published caller of `lab-ssh-guard`, and both guards reference `syndex-judge`. Retire in that order
  with separate approvals. The raw jumphost SSH tool still has active callers outside this migration.
- **Item 12 Wazuh guard retired (2026-12-06):** the operator approved unpublishing `wazuh-ssh-guard`
  after a fresh check found zero published callers. API readback verified it inactive. The private
  rollback archive was refreshed from the published graph first. The native SSH gate remains configured.
- **Item 12 change guard retired (2026-12-06):** the operator separately approved unpublishing
  `lab-ssh-guard` after a fresh check found zero published callers. API readback verified it
  inactive. The private rollback archive was refreshed first. Native repair and the SSH gate
  remained configured, and hub readiness passed.
- **Item 12 judge retired (2026-12-06):** no published callers remained. `syndex-judge` was
  unpublished and verified inactive with operator approval. Its private rollback copy was refreshed.
  The only registered workflows still published are the shared jumphost SSH tool, the two Qdrant
  helpers, and the n8n error handler. All four have active callers outside this migration.
- **Item 13 native-only candidate:** `SYNDEX_N8N_EXIT=1` disables every hub fallback to n8n and
  fails closed on unsupported or unavailable native ingress. It also rejects legacy saved-plan
  execution and keeps PostgreSQL Replay. New worker invocations in native-only mode require the
  native hub base. `python server.py n8n-exit-preflight` checks production ownership and bot identity
  before activation. Legacy source and private archives remain available for other installations
  and rollback. The candidate is local and Android wording changes are unreleased.
- **Item 13 native-only mode live (2026-12-06):** the hub now runs with `SYNDEX_N8N_EXIT=1`.
  The preflight verified all five migrated agents and Matrix bot identity. Stored Replay, Wazuh
  stats, hub readiness, and the native autosave read passed. A legacy fallback attempt was blocked
  before a network request. No dedicated Syndex workflow remains published. The four registered
  shared workflows are still published for other consumers. Android wording changes are unreleased;
  Matrix Qdrant and wiki write parity remain open.
- **Wazuh digest deployed (2026-12-06):** the hub and scoped SQL support opt-in hourly ntfy counts
  and a sample test in Settings. Hub health and the dry digest claim passed with delivery off.
  Hourly delivery was then enabled and ntfy accepted one sample digest. R4 was subsequently closed
  after the normal worker published the tagged outbox entry and recorded ntfy acknowledgment.
- **Items 11–12 published caller check:** the collector, Matrix workflow, both guards and the judge
  are still published. Matrix is the remaining published caller of the Wazuh guard. The collector
  and Matrix still call the change guard. Other published workflows call the raw jumphost SSH tool,
  shared Qdrant tools and n8n error handler. Those shared workflows have callers outside this exit.
- **Item 9 local intake groundwork:** `wazuh.runtime` defaults to n8n. With native ownership,
  the SQL intake reuses the existing suppression, deduplication and analysis budgets. It stores
  the exact analysis input in the same transaction as the alert. Even an in-flight legacy
  forwarding call uses that durable path after takeover, and its response tells n8n to stop
  before analysis. The old snooze trigger also stands by.
- **Item 9 hub route, tested locally:** `/hooks/wazuh-alert` calls `native_wazuh_ingest` first. With native
  ownership it answers 202 itself (404 when the database rejects the token) and forwards nothing; a queued
  analysis sets the hub's wake event for the future consumer. With n8n ownership, or when the database call
  fails, it forwards to n8n as before (n8n's `wazuh_ingest` takes the same durable path after takeover).
  `tools/lab_worker_endpoint_test.py` covers both.
- **Item 9 native analysis, tested locally:** `hub/wazuh_native.py` ports the live analysis path: Build Prompt
  (owner, `wazuh.lab_summary`), CVE context and the cached or fetched research bundle (CVE record plus SearXNG at
  `wazuh.search_url`), the Wazuh Analyst as a bounded tool loop (`ssh_check` through the native read-only
  executor, `web_search` capped at four, read-only `howto` / `wiki_search` / `wiki_page`; 30 model turns, 40 tool
  calls) and Parse Verdict (CVE severity floor, research gap). SQL `wazuh_native_claim` / `wazuh_native_action`
  claim one queued group, record Replay steps (model, tokens, tool input/output), store the verdict through
  `wazuh_store_verdict`, and close failures (group `error`), cancellation (`needs_action`) and a claim older than
  30 minutes (run crashed, group `error`); queued work whose group moved on is dropped. The hub thread runs with
  `SYNDEX_NATIVE_WAZUH=1` and native agents, wakes on intake and polls once a minute. Tests:
  `tools/native_wazuh_analysis_selftest.sql`, `tools/wazuh_native_test.py`.
- **Item 9 schedules and repairs, tested locally:** under native ownership `wazuh_native_claim` also does what
  n8n's two timers did: one due snooze, patch check, requested re-check or failed-run retry per call
  (`wazuh_claim_snoozed_owned`), and `wazuh_hourly_owned` once an hour after minute 5 (`lab_settings`
  `wazuh.native_hourly_at`); the legacy `wazuh_claim_snoozed` and `wazuh_hourly` stand by. Repair stage: an
  OOM-killed Docker container that `docker inspect` still shows stopped becomes an enrolled `container_start`
  template, queued for manual approval through the native repair executor (one per analysis, recorded in
  Replay). The group waits in `remediating`; the claim loop closes it through `wazuh_finish_guarded_plan` once
  the request is verified, denied, expired, stale or failed. A plan flag without this run's own pending request
  is dropped. Result shaping follows Build repair plan (CVE manual-review recommendations without commands,
  mitigation-in-place summary, "No one-click repair verified." prefix).
- **Differences from n8n that remain:** the wiki is read-only (corrections go into recommendations).
  Agent-written scripts (`proposed_fix`, CVE patch and mitigation plans) have no native executor (item 5 runs
  enrolled templates only), so they stay in the analysis for manual review, and the retry analyst that re-plans
  a failed script is not ported. The site-specific LXC memory and single-package plans of the live graph are not
  ported either. **Decision (2026-12-05): agent-written plans stay manual-only under native ownership**; no
  native script executor will be built for them. Still open: a shadow comparison on live alerts and the cutover
  (`wazuh.runtime = native`).
- **Follow-up actions (built, not deployed):** under `wazuh.runtime = native` the hub sends `WAZUH_LLM_ACTIONS`
  to `wazuh_native_request` instead of the `wazuh-agent-action` webhook. Re-analyse, take action and prepare
  repair run `wazuh_action` under a native run id and queue the group for the analysis worker. Investigate
  queues the question in `wazuh_native_check`; a second hub thread (`run_wazuh_check`, model role
  `wazuh-investigator`, `ssh_check` only, plain-text answer) claims it, replays as graph `wazuh-check` and
  stores the answer through `wazuh_store_investigation`. A failed model call is stored as the answer; a claim
  older than 30 minutes is swept. `approve_saved_plan` is refused (agent plans are manual-only). Bulk actions
  only change SQL state (a bulk re-analysis queues re-checks for the claim loop), so they go straight to SQL
  under both runtimes. Tests: `tools/native_wazuh_followup_selftest.sql`, `tools/wazuh_native_test.py` case 9,
  `tools/lab_worker_endpoint_test.py`.
- **Guard fixes (live since `882ff51`):** the native and legacy guard sources flag API-key files and check recursive
  deletion flags regardless of order. Shared regression vectors pass; the hub and jumphost gate run this version.
- The live `wazuh-ssh-guard` in n8n is older than `n8n/wazuh_guard.js` (no read-only rules or judge flag). The native
  port follows the repo file; n8n is not updated.

## Definition of done

- `mcp__n8n list_workflows`: no active Syndex workflow; `site/n8n/ids.json` keeps only non-Syndex entries.
- `grep -n "n8n(" hub/server.py` and `N8N_BASE` in `tools/` find nothing.
- Every `lab_agent` row shows `runtime = native`; Agents, Inbox, cancel and replay work for every agent.
- An n8n outage leaves Syndex fully working (test with the workflows unpublished, not by stopping n8n).
