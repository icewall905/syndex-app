# Syndex for Android

Native Android client (Kotlin + Jetpack Compose, Material 3) for **Syndex**, by TDGS Studios. Syndex is a syndicate
of AI agents running in the hub, with an index (the CMDB) for inventory, health and incidents.
The hub serves the web dashboard and API ([main README](../README.md)). This app talks
to your own hub (e.g. https://agents.example.net; hub source `hub/server.py`), so you need a running hub first
([docs/SETUP.md](../docs/SETUP.md)). The public package ID is `dk.tdgs.syndex`. It can be installed alongside the older `dk.tdgs.agents` app. Set your hub address and sign in after installation.

Four tabs in the bottom bar: **Needs you · Health · Incidents · CMDB**. **More** opens a grid with Agents, Assistant,
History, Wiki, Security, Uptime, Devices, Metrics and Map, plus Settings. Health carries the web top bar's count
(`health_badge`): red = CIs down, amber = only degraded (stale backups). The search button on every screen searches
CMDB items, incidents and wiki pages at once.

**Look and feel.** One design system (`ui/Design.kt`): spacing and radius tokens, a tightened Material 3 type scale
with tabular numbers, one card, section headers, stat tiles, haloed status dots, skeleton loading, empty and error
states, and pull-to-refresh on every list. The 16 web palettes (light and dark) drive every colour, and text on status
colours picks its own contrast (`onColor`, unit-tested across all palettes).

| Screen | What you can do |
|---|---|
| **Needs you** | Review approvals, Inbox items and Dispatcher progress. Approve, deny, acknowledge with Undo, dispatch with instructions, snooze or ignore checks, review Wazuh findings and Scout decisions, and inspect automatically handled work. Each approval says what the plan does in a few words that fit the phone; the agent's full text and the exact command are one tap away. |
| **History** | Every recent run across agents under Today / Yesterday / date headers, filter by agent or failed, full-text search. |
| **Agents** | "Your syndicate": the live map (agents on a ring around the Syndex hub, pulsing while working; tap one to open it), "Coming up" schedules, and one card per agent (hex avatar, role, duty, headline numbers, 14-day sparkline, models, tools). Tap for the agent page: KPIs, 30-day runs chart, tools, hosts, every run. |
| **Assistant** | Open the same chats as the web Assistant page (`/api/assistant`). Create or rename a chat, refresh its lab snapshot, and inspect answers and tool calls. When repair proposals are enabled, enrolled requests appear in Needs you. |
| **CMDB** | Native version of the web CMDB app (`hub/static/cmdb.html`). Overview KPIs (`cmdb_summary`), search, down checks, hotspots, workers, recent changes. **Configuration items** (`cmdb_cis`): type tabs, search, filters. **CI detail** (`cmdb_ci`): overview, relationships (approve / reject / retire), health check config, incidents, history with actor, discovery agent. **Blast radius** (`blast`): severity summary and grouped list with dependency path, optionally at incident time. **Data quality** (`cmdb_review`, `cmdb_jobs`): review links, gap actions, stale links, jobs, closed gaps. **Incidents**: search and filters; an incident shows a state stepper (opened → investigating → identified → resolved) and its timeline. Writes send `actor:"android"`. |
| **Service health** | Every CI with a check (typed checks and legacy TCP ports, `lab_health_cis()` set), one card per host plus one **Backups** card per PBS (`group:backup:<pbs>:<guest>`), down / warning counts, filters incl. Degraded and Check broken. A CI's Health tab lists its typed checks (`health_ci`) with detail and 24 h / 7 d uptime, and as on the web: **Send agent** on a degraded/down item (`health_dispatch`), **Edit** a check field by field (types and help from the hub's `health-fields.json`; `health_edit`), **Revert to file** (`health_revert`), **Remove** a check for a service that no longer exists (`health_remove`), Ignore health. |
| **Wiki** | Search (`wiki_search`), filters (flagged, deleted, tags), pages rendered with `[[Page]]` / `[[ci:<key>]]` links (red when missing), CMDB items / links / backlinks, history (open and revert a revision), wiki agent checks, lock from agent, move to another parent, delete. Editor with preview, formatting buttons, page and CMDB-item link pickers, tags and change note; a stale edit gets the hub's conflict message instead of overwriting. A CI's overview lists the pages that link it. |
| **Security** | The web Security page (`/wazuh/`): stats, issues by status, alerts with filters, insights (daily handling, top hosts and rules), not-an-issue rules. An issue opens a sheet with the analysis, evidence, timeline, notes, host notes and the decisions (re-investigate, send fix agent, snooze, known issue, not an issue, resolve, reopen). |
| **Uptime** | The Uptime responder page (`kuma.html`): approval mode (ask / block), approvals waiting, Kuma inbox, down now, muted monitors (unmute), monitors with notes and acknowledge, recent alerts. |
| **Devices** | The Scout's device inventory (`scout_devices`): filters, search, and a device sheet with ports, addresses, CMDB link, cases, history and scans. |
| **Metrics** | Resource charts per probe host (`/api/metrics`): metric and 1 h / 24 h / 7 d choice, smooth line charts with axes; drag to read a value. |
| **Map** | The CMDB topology (`topology`) as a zoomable graph: nodes by type with a health ring, unverified links dashed; tap opens the CI, long-press refocuses. |
| **Settings** | Appearance (16 palettes, light / dark / system), notifications, hub sections as on the web, **ntfy** (server, topic, token, send test; admins), including **Wiki agent** and **AI models** (primary / fallback per role, concurrency: at once, low priority, wait; Test; per-model **At once** = endpoint cap across every role and model on one host:port, running now; gateway usage per role and model). |
| **Run** | Native Replay/Live theater from the hub's run story: phase strip, a stage map of who the agent is talking to (model, hosts, web, Syndex), a caption of the current step, play/pause/step controls, a timeline per actor and a card per step (the model's reasoning, commands with output, searches). Running runs poll live. Error + Acknowledge, link to the web theater. |

## Notifications

Approvals use the hub's configured review window. Syndex uses no push service
(no Firebase), so the phone asks the hub:

- **Live watcher** (default on): a foreground service polls `/api/lab/view?view=overview` every
  30 s – 5 min (default 1 min) and keeps a silent "Watching agents" notification. Allow it to
  ignore battery optimisation (button in Settings) or Android may pause it.
- **Fallback**: WorkManager every 15 minutes, which also restarts the watcher if it was killed.
- While the app is open it refreshes every 10 s, like the web page.

**Watchdog** (outside the lab): if the hub has not answered for 10 minutes, or it answers but no health check
has run for 10 minutes (`health_last_check` in the overview), the phone posts one high-priority "Syndex has stopped
watching the lab" notification and clears it when things recover. It works as an outside observer of Syndex itself.

New events become notifications, each opening the item in the app:

| Channel | When | Tap opens |
|---|---|---|
| Approvals (high) | a command, repair or CMDB change waits for approval; a plain command has **Approve & run / Deny** buttons (device must be unlocked), plans are reviewed in the app | Needs you, scrolled to the approval |
| Outages (high) | a health incident; buttons **Send agent** and **Snooze 1 day** | Needs you, scrolled to the item |
| Inbox items (high) | another new Inbox item | Needs you, scrolled to the item |
| Routine findings (silent) | a device came or went, a CVE without a patch | Needs you, scrolled to the item |
| Agent reports | a dispatched agent finished; a report on an outage that is still in the shade updates that notification instead | that dispatcher run |
| Automatic repairs | an agent fixed something, or ran a command, without asking; silent when it worked | that run |
| Failed runs | an agent run errored | that run |

The hub writes the words (`notice` on `attention`, `dispatches` and `health_closed` in the overview, from
`lab_attention_notice()`); with an older hub the app builds its own. `notify/Plan.kt` decides what is said and when it
sounds, `notify/Notifier.kt` draws it:

- **An outage is one notification.** It appears silently, sounds after 10 minutes if it is still open (at once when a
  check has `critical = true`) and again when it escalates. The cause and next step are added silently. On recovery
  it says so for an hour, then clears.
- Notifications whose item left the Inbox are taken down. More than two new items in one poll are one digest.

The first poll after sign-in only remembers what is already open (except approvals), so you are
not flooded. Every channel can be tuned in Android's notification settings or switched off in the
app's Settings.

## Home-screen widget

Add the **Syndex** widget for what needs you at a glance: CIs down, approvals, inbox count, or "All clear", tinted by
severity and updated by every poll. Tap opens Needs you.

## Sign-in

Same username and password as the web page (Settings → Hub URL / Username / Password). The app
sends them as HTTP basic auth, which `hub/server.py` accepts alongside browser sessions. The app
stores its hub credentials in private storage with Android backups disabled.

## Install with Obtainium (official builds)

In Obtainium, add `https://github.com/icewall905/syndex-app` and set **Filter release titles by regular expression**
to `^Syndex `. Leave **Include prereleases** off. You can also download the signed APK from the
[GitHub releases](https://github.com/icewall905/syndex-app/releases).

Official builds start with `https://agents.example.net`. Enter your own hub address in Settings. GitHub Actions
builds and tests the app. Official release APKs are signed locally with the public distribution key.

Syndex Inbox notifications sent through ntfy use HTTPS App Links. On a device with the matching
signed app and verified domain, tapping a notification opens **Needs you**. Other clients can follow
the same link to the web Inbox.

## Build your own (fork + CI)

1. Fork the repo on GitHub and enable Actions.
2. Optional: set the repository **variable** `SYNDEX_DEFAULT_URL` (Settings → Secrets and variables → Actions →
   Variables) to your hub's URL. It becomes the URL a fresh install starts with (`DEFAULT_URL` in
   `app/build.gradle.kts`) and sets the notification App Links host. Without it the build uses
   `https://agents.example.net`. To verify the domain, set `site.hub_url` to the same HTTPS origin and
   put your release APK's SHA-256 certificate fingerprint in `android.public_app_link_fingerprints` in
   the hub's site config. The hub serves it at `/.well-known/assetlinks.json`.
3. Make a release keystore once and keep it safe (an APK signed with a different key will not install as an update):

   ```bash
   keytool -genkeypair -v -keystore syndex-release.jks -alias syndex -keyalg RSA -keysize 4096 -validity 10000
   base64 -w0 syndex-release.jks > syndex-release.jks.b64
   ```

4. Add the repository **secrets** (the same four also sign the Status app):

   | secret | value |
   |---|---|
   | `ANDROID_KEYSTORE_BASE64` | contents of `syndex-release.jks.b64` |
   | `ANDROID_KEYSTORE_PASSWORD` | the keystore password |
   | `ANDROID_KEY_ALIAS` | the key alias (`syndex` above) |
   | `ANDROID_KEY_PASSWORD` | the key password |

5. Push to `main` (or run the workflow by hand). Without the secrets CI still runs the unit tests and a debug build,
   but publishes no release. Point Obtainium at your fork.

An app signed with your key cannot update one signed with another: uninstall the other build first.

## Build locally

```bash
cd android
./gradlew :app:testDebugUnitTest assembleDebug   # debug installs as dk.tdgs.syndex.debug, side by side
SYNDEX_DEFAULT_URL=https://agents.example.net ./gradlew assembleRelease   # signed if keystore.properties exists
```

Debug builds allow plain HTTP. For `tools/preview.py` on your workstation, use the Android Emulator host
alias and the port printed by the preview tool.

Release signing uses `keystore.properties` (git-ignored) in `android/`: `storeFile`, `storePassword`, `keyAlias`,
`keyPassword`. CI writes it from the secrets above for forks that use CI signing. For an official release, download
the `syndex-unsigned-release` artifact from the successful Android workflow for the release commit. Sign it with the
dedicated public distribution key and verify the APK and certificate with `apksigner verify --print-certs` before
attaching it to a GitHub release. Keep signing materials out of source, logs and release assets.

## Code map

| path | what |
|---|---|
| `data/Api.kt` | hub client (`/api/lab/view`, `/api/lab/action`, `/wazuh/api/action`) |
| `data/Models.kt` | lenient parsers for the hub's JSON |
| `data/Cmdb.kt` | ports of `cmdb.js` vocabulary: CI types, relationship kinds, severities, health, history text |
| `data/Text.kt` | ports of `common.js`: `describeAttention`, `toolLabel`, `agentOutput`, `ago`, `dur` |
| `notify/Poller.kt` | `diff()`: what is new since the last poll; posts notifications |
| `notify/AlertService.kt` | foreground watcher + 15-min WorkManager fallback |
| `notify/Notifier.kt` | channels, notifications, deep-link extras |
| `notify/Receivers.kt` | Approve/Deny from the notification, restart on boot/update |
| `data/Security.kt`, `Uptime.kt`, `Devices.kt`, `Metrics.kt`, `Topology.kt` | parsers for the Security, Uptime, Devices, Metrics and Map screens |
| `notify/Widget.kt` | home-screen widget |
| `ui/Design.kt` | design system: tokens, type scale, cards, states, `RefreshList` |
| `ui/` | Compose screens |

When the hub's JSON or actions change (`sql/lab_agent.sql`, `common.js`), mirror it in
`Models.kt` / `Text.kt` / `NeedsScreen.kt`; CMDB changes (`sql/cmdb_topology.sql`, `cmdb.js`) go in
`Cmdb.kt` / `ui/CmdbScreens.kt`.
