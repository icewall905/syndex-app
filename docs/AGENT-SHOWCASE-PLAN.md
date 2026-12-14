# Make Syndex’s agent work easy to show

## Goal

Within 15 seconds of opening Overview, a first-time visitor should be able to find a concrete example of autonomous work. After watching a case in about 45 seconds, they should be able to explain what triggered the agent, which evidence changed its decision, what it did or recommended, and how the outcome was checked. They should also be able to identify where the model contributed and where Syndex or an operator took over.

Overview already has the Agent Map, live step previews, distinct investigation outcomes, and an Inbox. Replay already has a stage, a step feed, a timeline, and a larger-text Presenter mode. The plan uses those surfaces and the existing run evidence. It leaves investigation, scheduling, and repair permissions outside the scope of the presentation work.

## 1. Put outcomes on Overview

Add a **Watch a case** entry alongside Live activity. On a quiet day it should still open a complete story in one click. Show one featured case with the outcome as the headline, the agent name, the trigger in plain language, and one decisive piece of evidence. A link opens the guided Replay at its first beat. Keep Inbox and approvals visible in the operator’s normal workflow.

Start with two pinned cases. In a later release, show **Recent decisions** when there are eligible live records. Add a bounded server-side selection to the existing Overview response in `sql/lab_agent.sql` and render it in `hub/static/overview.js`. Use structured report, approval, and verification records to identify candidates. Within a rolling seven-day window, pick the newest evidence-backed case per outcome and display up to three. Require a usable Replay link and give verified fixes, recoveries without a fix, and evidence-backed reports an opportunity to appear. A successful process exit by itself establishes only that the run completed.

Group routine polls into a quiet activity line, such as “Status checked 12 times in the last hour.” Count a poll there only when its structured outcome and agent-specific result show routine no-change work. A Scout pass that observed devices can still show its observed count, and a Wiki review that flagged missing evidence should say so even if it made zero model calls. Keep full History and surface failed runs and pending decisions through the existing operator views.

**Acceptance:** A quiet installation still has two playable cases. A burst of Status polls cannot displace the featured case. A flagged Wiki review, an unresolved investigation, and a verified repair render with visibly different outcomes. The Overview selection is a bounded query and adds zero per-card fetches or model calls.

## 2. Add a guided view inside Replay Theater

Build **Guided** playback on the existing Replay stage. Open it by default from a featured case. Preserve the existing step-by-step view and deep links from History, incident records, and Live activity. Offer **Full trace** from the guided view, preserving the selected evidence step when switching. Keep Presenter as the larger-text display control.

Use three to five beats per case. Begin with the trigger, show the observations that affected the decision, and finish with the disposition and its verification state. Each beat includes one sentence, one evidence excerpt with units or state where available, and a link that selects the source step or opens its underlying record. Use deterministic summaries from structured evidence and reviewed copy for pinned cases. Keep live runs in the current live view until there is an outcome to summarize.

Provide Play, Pause, Back, Next, and restart controls. Target about 45 seconds at normal speed and allow the viewer to advance manually. Distinguish playback length from actual wall time. Use the existing keyboard controls where practical, support reduced motion, and ensure the beat text and evidence links work without the stage animation. Verify the layout on a phone and a shared screen.

Add an optional `beats` field to the existing story payload in `hub/run_story.py`. Reference steps by their index within the returned story and reference linked records by type and ID. Keep the existing step schema and verify that older runs, current links, and Android still use the full trace when beats are absent. For run summaries, keep these states distinct:

| State | Evidence the UI should show |
| --- | --- |
| Investigation complete | The reported conclusion and the observation supporting it |
| Awaiting approval | The pending decision and what prompted it |
| Recovered without repair | A subsequent passing check and the recorded absence of a repair |
| Verified repair | The recorded action, its authorization when available, and a passing independent check |
| Incomplete or verification failed | The unavailable or failing evidence and any recorded next step |

Use the existing outcome as input, then confirm the supporting record before presenting a stronger claim. A successful repair command alone is insufficient to say that service recovered. Fall back to the full trace when the evidence needed for a guided claim is missing.

**Acceptance:** Every beat opens its supporting evidence. The viewer can pause or skip at any point. Existing live and historical run links still work, and switching views preserves context. A fixture with a successful command and a failed follow-up check cannot produce a “Verified repair” ending.

## 3. Make the model’s contribution visible

Add a compact case summary with the model used, actual elapsed time, and whether a fallback was used. A run with zero model calls can say “Rules and checks only.” For runs with multiple backends, show the successful backend or backends and label fallback from recorded execution data. Reuse recorded timing for a simple breakdown of model inference, waiting, and tools where those measurements exist.

The current trace can contain a backend alias. Resolve it to a display name from the model gateway when the run records reliable metadata. Show parameter count and “local” only when explicitly verified for that backend. For new runs, capture public display metadata at execution time so changes in Settings do not rewrite the history. Older runs can show the recorded alias and leave optional metadata blank. Do not send endpoint URLs, addresses, credentials, or raw model output in the summary payload.

Label individual guided beats with the actor when it matters. For example, “Health check detected slow response,” “Dispatcher chose a direct probe,” and “Operator approved restart.” Use the recorded approval event or automatic policy decision for attribution. When the evidence does not establish who authorized a repair, omit the attribution from the card and choose another case for the approval demo.

**Acceptance:** A case with fallback names the backend that actually completed the relevant call. A model-free case shows zero model calls. Unknown model size or locality never appears as confirmed. A viewer can tell which decision came from the model and which came from a rule or an operator.

## 4. Show the Scout → CMDB → Wiki handoff

Add an **Agent activity** timeline to the existing CMDB host inspector. Show Scout observation, Wiki page queued, Wiki review, and its result. Link to the Scout and Wiki runs, the page, and the revision diff when one exists. Show a review that flagged missing evidence as a result with its reason. Preserve timestamps so a viewer can see that the jobs worked asynchronously.

Start with the canonical CMDB key, Scout run ID, Wiki page slug, queue reason or CMDB change ID, Wiki review run ID, reviewed revision, and resulting revision if saved. Existing queue and review data lives in `sql/wiki.sql`, `sql/wiki_native.sql`, and the native agent traces. The current review clears queue fields on completion. Where that loses provenance, record the causal reference when the stub is queued and attach it to the review target before the queue fields are cleared. Write it in the existing transactions and make retries idempotent. Scope reads to the selected host and reuse existing page, revision, and Replay links.

An explicit causal link is required for wording such as “Scout queued this review.” Older observations with a shared host can appear in the same timeline as separate activity. Resolve aliases at ingestion to the canonical host and retain that identity through review. A canceled or stale review stays distinct from a saved revision.

**Acceptance:** A fictional host produces a single timeline from discovery to Wiki verdict, and an updated page opens the exact diff. A retry or alias observation does not duplicate the handoff. A page flagged for insufficient evidence produces no revision link. An old pair of events with no recorded handoff never implies causation.

## Pinned cases and data

- **Latency alert that clears on inspection.** Model the observed case with a fixture containing the threshold breach, corroborating service state, the fast direct probe, and the conclusion that the spike did not reproduce. Preserve the difference between a single healthy probe and proof of lasting recovery.
- **Repair with independent verification.** Choose a case whose records include the decision to act, who or what authorized it, the action, and a passing later check. Include enough of the initial failure and verification to make the before and after legible. Use a fixture based on that sequence for repeatable playback.
- **Scout hands off to Wiki.** Add this third case when the timeline is implemented. Use an observed fictional host, a queued page, and a revision or a flag for insufficient evidence.

Ship generic fixtures using fictional names and documentation addresses. Label them **Recorded example** when adapted from reviewed evidence, or **Simulated example** when constructed. Label authenticated recent runs **Live lab** and show their recorded date. Keep the pinned cases playable from bundled fixture data when the live lab is quiet, the source run ages out, or the database is unavailable in local preview. The fixture route is view-only and offers no steering, approval, or repair actions. Keep the initial release in the dashboard’s existing access model. Any public showcase would use the reviewed fixtures only and can be scoped as a separate task.

## Delivery order and release checks

| Phase | Deliverable | Release check |
| --- | --- | --- |
| 1 | Watch a case, two pinned fixtures, and Guided Replay | Run both cases on desktop and phone, with keyboard and reduced motion. Confirm every beat links to the intended evidence and that ordinary Replay still opens from History. |
| 2 | Recent decisions, routine-poll aggregation, and model provenance | Exercise quiet data, a poll burst, missing and archived traces, fallback, model-free work, pending approval, and failed verification. Compare the Overview payload and query timing before and after. |
| 3 | Scout-to-Wiki timeline and third fixture | Exercise alias resolution, repeated observations, stale or canceled reviews, an evidence gap, and a successful revision. Verify link access and the exact revision diff. |

Use `tools/run_story_test.py` and `tools/replay_trace_selftest.sql` for story and trace behavior, `tools/dispatcher_selftest.sql` for outcome fixtures, and `tools/wiki_native_selftest.sql` for Wiki queue and revision behavior. Run SQL tests against a disposable database. Add regression cases for mislabelled verification, unsupported model metadata, and lost handoff provenance. Run the repository leak check and site-value check before committing any examples. Use an isolated preview before any live rollout and verify the corresponding dashboard paths after deployment.

For the first release, give three people unfamiliar with Syndex the Overview and ask them to pick a case without coaching. Aim for all three to start a case within 15 seconds and at least two to explain the decisive evidence, the result, and the model’s role after one viewing. Record where they hesitate and revise the headline, beat, or link they missed.

## Implementation references

- [Overview markup](../hub/static/index.html), [Overview activity](../hub/static/overview.js), and [run outcomes and Overview payload](../sql/lab_agent.sql)
- [Replay Theater](../hub/static/replay.js), [story builder](../hub/run_story.py), and [model gateway](../hub/server.py)
- [CMDB inspector](../hub/static/cmdb.js), [Wiki queue](../sql/wiki.sql), [native Wiki review](../sql/wiki_native.sql), and [Scout and Wiki operations](OPERATIONS.md#syndex-scout)

## Implementation status

- Overview has three bundled, labelled simulations with keyboard navigation, manual stepping, and timed playback. The simulation player uses a separate read-only dialog. Existing Replay has timed guided playback and evidence links for compatible completed runs. It prefers recorded evidence quoted in the report and falls back to the first and last successful evidence steps when the record provides no stronger link. Guided playback preserves the full trace and presents the original report as the conclusion.
- Overview has a bounded query for up to three recent Dispatcher decisions and a separate count of routine Status polls. Replay displays recorded backend aliases and fallback status. Native tool-loop traces can now snapshot operator-verified model size and locality when both the configured endpoint and upstream model match the private site declaration. Historical runs without these fields retain their original labels.
- The host inspector shows the Scout-created Wiki queue event and up to 20 logged review events per page. New Scout-created stubs persist the initiating run ID. Applied verdicts come from the existing review log. Native preview, stale, canceled, expired, and unfinished events are recorded independently of scheduling and review caps. Saved revisions link to the exact diff against their predecessor.
- The full SQL suite passed on a disposable, network-isolated PostgreSQL 17 container, including fresh install, idempotent apply, Scout provenance, and Wiki cancellation. Replay story tests, syntax checks, and leak checks ran locally. A standalone headless Chrome check exercised the three simulation buttons, keyboard navigation, playback controls, restart, and focus restoration at two viewport sizes. The three-person usability check remains pending.
- Released as `e66b811` on 2026-12-14. Applied Wiki SQL before Scout and native Wiki SQL, then applied the agent and Overview SQL and deployed the hub and static assets. Authenticated requests confirmed two recent decisions on Overview, a completed Replay with guided evidence, and Wiki activity data. Hub liveness, public readiness and public status passed. The full visual walkthrough of the authenticated dashboard remains pending.
